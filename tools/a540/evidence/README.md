# 20G81 A540 offline evidence

All JSON files in this directory contain metadata and hashes only. No AIR
bitcode, metallib, OTA, firmware, kernel image, NIR, IR3 binary, or proprietary
content is committed.

## AIR inventory

- Result: **188/188 modules decoded and verified**.
- QuartzCore: `141` modules, `39` vertex / `95` fragment / `7` kernel.
- RenderBox: `47` modules, `18` vertex / `29` fragment.
- All decoded triples: `air64-apple-ios16.6.0`; MTLB `VERS=(2,5,3,0)`.
- Input hashes: QuartzCore `dfddb26f...1aa574`, RenderBox `ebc56770...0d7906f`.
- Selected modules: QuartzCore #2 `upsample_vert_lpf`, #17
  `upsample_frag_lpf`, #8 `path_rect_vert_lpf`, #50 `path_rect_frag_lpf`,
  RenderBox #0 `plane__vertex`, #5 `plane_color_fragment`.
- Tool: macOS x86_64, Python 3.12.16, LLVM 20.1.8 `llvm-dis`.

## Gen5 compiler and stage link

- Host: Linux x86_64 `ai`, Python 3.12.13.
- Pins: Hakios `63fc2b4633bac3af8e57dadab9f5a8d4cb940438`, Mesa
  `mesa-25.0.7` commit `742a20f48c59e8649533c84c4d49dd95b403f5da`, libdrm
  `libdrm-2.4.125` commit `76a1e97a9a7c29fa3035bb370d654791bdc23d90`, zlib
  `1.3.1`.
- Local patch: `tools/a540/patches/a5xx-air-half.patch`, SHA-256
  `9fcea3afccfdcea7c4ffdb4b2f9269299ab4023dd77de22d0e952049cc991b6b`.
  Canonical LF audit: the previous `2db3c435...` value was the same 130-line
  patch materialized with CRLF on Windows; converting all CRLF to LF gives the
  Git blob bytes, SHA-256 `9fcea3af...`, and passes `git apply --check` against
  pristine Mesa 25.0.7. The CRLF working copy does not apply cleanly, so the
  repository pins canonical LF bytes. No patch content was hidden by the hash fix.
  It lowers A5xx flat 16-bit fragment inputs, widens 16-bit A5xx vertex outputs
  before VPC, and factors the A5xx/A6xx `stib` type-position check into a shared
  validator predicate without relaxing unrelated checks.
- Gen5 query: physical chip `0x05040001` resolves to `FD540`, generation `5`,
  `4` SP cores, highest bank bit `15`.
- TGSI -> NIR -> IR3 control: passed.
- QuartzCore #2: NIR `88`, IR3 disassembly `27` lines, binary `256` bytes /
  `64` dwords, `max_reg=5`, `max_half_reg=-1`.
- QuartzCore #17: NIR `211`, IR3 `70` lines, binary `640` bytes / `160` dwords,
  `max_reg=5`, `max_half_reg=-1`.
- QuartzCore #8: NIR `192`, IR3 `54` lines, binary `512` bytes / `128` dwords,
  `max_reg=5`, `max_half_reg=0`.
- QuartzCore #50: NIR `36`, IR3 `25` lines, binary `256` bytes / `64` dwords,
  `max_reg=1`, `max_half_reg=-1`.
- RenderBox #0: NIR `81`, IR3 `24` lines, binary `256` bytes / `64` dwords,
  `max_reg=2`, `max_half_reg=0`.
- RenderBox #5: NIR `57`, IR3 `15` lines, binary `128` bytes / `32` dwords,
  `max_reg=0`, `max_half_reg=1`.

`max_half_reg=-1` is Mesa's signed sentinel for no half register use. The
report does not infer register occupancy from disassembly text such as `r63`.

### Stage-link checks

- Positive QuartzCore #2 -> #17: `cnt=3`, `max_loc=8`, slots `32/33/34` at
  locations `0/4/6`, masks `15/3/3`, registers `15/19/21`.
- Expanded positive QuartzCore #8 -> #50: `cnt=3`, `max_loc=3`, locations
  `0/1/2`, registers `21/14/15`.
- RenderBox #0 -> #5: `cnt=0`, `max_loc=0`.
- RenderBox #27 -> #30 (`half` slot 35): `cnt=4`, `max_loc=5`; the VS output is
  full and its disassembly contains `cov.f16f32`, while the FS keeps `ldlv.u32`
  followed by `cov.f32f16`.
- RenderBox #18 -> #21 (`signed int` slot 37): `cnt=6`, `max_loc=16`; the VS
  contains `cov.s16s32` and the FS contains `cov.s32s16`.
- Negative missing-output RenderBox #0 -> QuartzCore #17: refused with
  `missing_vs_outputs=3`.
- Negative width QuartzCore #8 -> #17: refused at slot 32, `VS 1, FS 4`.
- Negative base-type QuartzCore #8 -> RenderBox #35: refused at slot 32,
  `VS 2, FS 1`.
- Negative name QuartzCore #3 -> RenderBox #6: refused at slot 32,
  `texcoord0` versus `image_coord`.
- In all four precheck refusals, `link.called=false`; the linker is not invoked
  after a rejected precheck.
- Wrong-entry and wrong-stage compile probes both return `5` with the exact AIR
  entry/stage mismatch messages.

Synthetic stage-link cases in `synthetic_stage_link` cover partial `0x3`, sparse
`0xb`, two disjoint sparse packed ranges, empty mask, mask beyond declared
width, packed-end beyond `total_in`, `inloc == total_in`, and packed overlap.
Only precheck-passing cases invoke `ir3_link_shaders()`. For sparse `0xb`, the
declared width is 4, consumed components are `popcount=3`, and the packed span
is 3 dwords; Mesa's `util_last_bit`-based varmask marks a conservative 4-dword
span, which is recorded separately. The two-range case is packed as `[0,3)` and
`[3,5)`, while Mesa's varmask is bits `0..5`, `max_loc=6`.

`stib_typed_sources` records the shared validator predicate for gen5 src1 and
gen6 src3, with f16/u16/s16 positive cases and wrong-position, wrong-size, and
extra-half negative cases.

`half_varying_semantics` independently records CPU widening/narrowing vectors
for half zero/negative-zero/subnormal/normal/finite/infinity extrema, signed
int16 boundaries, and uint16 boundaries. All 22 round-trip exactly. The report
marks all hardware values unverified and notes that the 20G81 corpus has no
unsigned 16-bit varying pair.

### Function constants

RenderBox #5 `plane_color_fragment` declares function constant index `1` with
type `i1` and no module default value. The report records three compile variants
and explicitly marks all as non-CA values:

- `missing`: `supplied=false`, bits `0`, provenance
  `missing_defaulted_to_zero`, source `hakios_missing_default_zero`.
- `explicit_zero`: `supplied=true`, bits `0`, provenance
  `synthetic_zero_override`, source `probe_override_0`.
- `explicit_nonzero`: `supplied=true`, bits `1`, provenance
  `synthetic_nonzero_override`, source `probe_override_1`.

The missing-value variant is a synthetic zero fallback, not evidence of the real
CoreAnimation pipeline constant.

### Full two-library corpus

Each of the 188 modules ran in its own subprocess. `corpus.json` retains the
per-module first failure and failure log reference.

| Stage | Modules | Reader | NIR | IR3 | Assemble | Timeout | Crash |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| vertex | 57 | 57 | 57 | 57 | 57 | 0 | 0 |
| fragment | 124 | 124 | 124 | 124 | 124 | 0 | 0 |
| kernel | 7 | 7 | 3 | 3 | 3 | 0 | 0 |
| **total** | **188** | **188** | **184** | **184** | **184** | **0** | **0** |

The only four failures are QuartzCore #72-#75
`tile_downsample_{1,2,4,8}`. The AIR reader decodes them, but AIR translation
refuses their imageblock input with an explicit tile-shader explanation:
CoreAnimation builds these only behind `supportsTileShaders` / Apple4, while the
planned device path claims at most Apple2. They are recorded as expected,
unsupported NIR inputs, not IR3 crashes.

The previous six A5xx half-precision failures were fixed and now pass through
IR3 assembly:

- `QuartzCore#137 inplace_copy_lph`: `stib` typed half value at src1.
- `QuartzCore#138 stroke_line_frag_lph`: flat `ldlv` half conversion.
- `RenderBox#20 stroke_lines_fragment`: flat `ldlv` half conversion.
- `RenderBox#21 stroke_joins_fragment`: flat half/integer conversion.
- `RenderBox#30 path_exterior_fragment`: flat `ldlv` half conversion.
- `RenderBox#42 uber_resolve_fragment`: `stib` typed half value at src1.

RenderBox #43 `resolve_color_fragment` also passes after treating its two AIR
resource names at image index 0 as aliases of one NIR image binding.

This qualifies the offline compiler path only. It does not qualify hardware
execution, firmware loading, SMMU ownership, Metal API behaviour or pixels.

## Host-side V0/V1 command and ring contract

`a5xx-host-v0-v1.json` is emitted by `a5xx_host_probe.py` with no device,
MMIO, DRM ioctl, firmware, or RPM access.

- Pinned sources: Mesa `freedreno_pm4.h` SHA-256
  `74f9a3fd...d996c` and `adreno_pm4.xml` SHA-256 `38910be0...8af7218`;
  LineageOS `9932c9e3` `adreno_ringbuffer.c` blob
  `f478a34d1129425835e16dbd0391c31d214f085d` and `adreno_pm4types.h` blob
  `ec2c29b929c16838e2ce2af021dd9b2f798cbb8c`.
- Fixed header golden vectors cover type-4 register packets and type-7
  `CP_EVENT_WRITE`, `CP_NOP`, `CP_WAIT_FOR_IDLE`, and `CP_MEM_WRITE`.
- V0 command digest is
  `e3257f90670dc9ca7c5f54e26373a3aac19c1bb879385c51e28c12b2fb05fcda`
  over 8 little-endian dwords. The independent decoder reconstructs all three
  packets and payloads.
- Ring tests separately establish the empty/full sentinel rule and the fixed
  final dword: `wptr == rptr` remains empty, equality at the RPTR boundary is
  refused, and index `15` of a 16-dword ring stays `0xA5A5A5A5` throughout a
  tail wrap. A tail wrap writes one CP_NOP header with skip count `1` at index
  `14`, places the next packet at `0`, and never writes index `15`.
- Failure cases prove refused allocations leave both WPTR and the entire ring
  snapshot unchanged.
- IOVA tests cover high/low 32-bit split, guard boundaries, alias refusal,
  free/reallocation generations, a window ending at `2^64`, and overflow.
- V1 is a fixed marker-only submission: empty NOP then
  `CP_EVENT_WRITE(CACHE_FLUSH_TS | IRQ)` with low/high marker IOVA and fence
  `0x12345678`. Its digest is
  `bf2991689e4bcc6c8a7e92b830fd060cd82f671b13df00f5d5320d7ad39ce5d2`.
  A matching page writeback is authoritative; IRQ and RPTR alone leave the
  fence pending. Duplicate/late IRQ, duplicate writeback, timeout quarantine,
  sequence wrap, and stale-generation writeback after reopen are covered.
- The report explicitly sets `hardware=false`, `pixels=false`, and
  `device_access=false`.
- `a5xx-host-cpp-core.json` records the ASan/UBSan differential check of the
  fixed-buffer C++ cores `AdrenoA5xxHost.{h,cpp}` and `AdrenoA5xxV2.{h,cpp}`
  against the Python V0/V1 and V2 vectors. It covers the 16-dword V0/V1 ring,
  fixed marker/fence, low/top IOVA boundaries, timeout/dirty events, the
  separate 64-dword V2 ring, fixed target/blit/marker range validation,
  both V2 stream digests, byte-identical CPU-reference/decoded frames, guard
  and capacity refusal, timeout isolation, and the pinned Mesa 25.0.7 source
  checks with explicit host-golden-vs-Mesa differences. It remains host-only.

## Host-side V2/V3 clear and triangle fragments

`a5xx-host-v2-v3.json` is emitted by `a5xx_offscreen_probe.py`.  The record is
explicitly `hardware=false`, `pixels=false`, and `gpu_execution_ready=false`:
it models reviewed A5xx command fragments, not a complete firmware/GPU
execution context.

- Pinned A5xx layout sources are Mesa 25.0.7 `a5xx.xml` (`5d77e21f...f0466`),
  `fd5_draw.c` (`0ac09aa5...3c7e5c`), `fd5_emit.c` (`784b61bc...b4e062`),
  `fd5_gmem.c` (`580dbe66...bc81f`), and `fd5_format.c`
  (`65f06be8...8073a9`).
- V2 `clear_256x256_rgba8_linear`: 54 PM4 dwords, digest
  `3643faaf...f4e8fd`, clear dword `0xff302010`; CPU-reference and decoded
  output SHA-256 are both `2ad7a8b5...e570846`.
- V2 `clear_63x37_noncompact_bgra8`: pitch `320`, active row `252`, row-tail
  sentinel `68` bytes, 54 PM4 dwords, digest `2932ddad...d61f8b`, clear dword
  `0x44112233`; CPU-reference and decoded output SHA-256 are both
  `ea518bf9...b99deed`. All 37 row tails remain `0xA5`.
- V3 `triangle_63x37_noncompact_bgra8`: fixed three-vertex NDC triangle,
  16-bit indices `[0,1,2]`, one draw, depth disabled, blend disabled, scissor
  and viewport equal to the target. The 57-dword fragment digest is
  `ea4fc6ad...dcc9ec`; CPU-reference and decoded-image SHA-256 are both
  `6247a7fc...89c719c`; 1,860 bytes changed from the sentinel image and every
  row tail remains `0xD7`. Its synthetic shader contract SHA-256 is
  `cc50c963...1d9bf` and is explicitly `gpu_executable=false`; no IR3 binary is
  claimed for this host-only triangle.
- The V3 negative case replaces index 2 with `9` and is rejected before
  rasterization with `16-bit index exceeds the bound vertex buffer`.
- In both V2 and V3, a matching simulated fence writeback completes the
  `CompletionModel` while the target bytearray remains entirely at its sentinel.
  Pixel changes occur only through an explicit `apply_decoded_clear` or
  `execute_decoded_triangle` call, so a fence cannot fabricate correct pixels.

## V3.1 compiled AIR shader and host triangle evidence

`20g81-v3-program.json` is emitted by `v3_shader_probe.py` against the pinned
Mesa 25.0.7 + Hakios main tool build. It is split into:

- `air_full_chain`: the real `AIR bitcode -> air2nir -> NIR -> IR3 -> assemble`
  path plus Mesa `ir3_link_shaders()` for the project-authored
  `v31_attr_vs.ll` and `v31_interp_fs.ll`.
- `independent_nir_backend`: a separate `TGSI -> tgsi_to_nir_noscreen -> IR3`
  reference built in the same pinned tree. It intentionally does not use the
  AIR reader and does not claim identical IR3 bytes.

Key AIR results:

- VS `6cd39280...eeec9ece`, 32 dwords/128 B, `max_reg=1`, `constlen=0`,
  `instrlen=1`; FS `026c60df...c73b040`, 32 dwords/128 B, same footprint.
- The FS full-width smooth varying is at slot 32, `inloc=0`, regid 252; its
  sole MRT0 output is slot 4/regid 2. The VS position/color outputs are
  regid 0/regid 4.
- Real Mesa link result: `called=true`, `max_loc=4`, `cnt=1`,
  `varmask=[15,0,0,0]`, color at loc 0, clip locs 255.
- The real negative `v31_dead_fs.ll` compiles to `total_in=0`,
  `varying_in=0`, zero IR3 compmask; Mesa `ir3_link_shaders()` reports
  `slot 32: fragment IR3 input is missing`.

`a5xx-v31-host.json` is emitted by `a5xx_v31_probe.py` and is a host-only
V3.1 draw model over that compiled evidence:

- 63x37 BGRA8, pitch 320, stride 12, four guard-validated fixed IOVAs;
- fixed sequence `0x22220001` and 344-dword stream digest
  `7634d6a3...523b978c`, with exact VS/FS binaries loaded through direct
  `CP_LOAD_STATE4` packets and separate `SP_VS/FS_OBJ_START` address pairs at
  stream packet indices 151/158, checked by binary SHA-256;
- V3.2 validates both halves of each shader-object address, all private-memory
  words, the 128-byte size/alignment, fixed ownership and non-alias against the
  target/vertex/index/marker ranges; independent mutation negatives reject each
  VS/FS object payload word, resource alias/ownership error, truncated mapping,
  draw/fence reordering and every earlier channel/stride/mask/slot/format case;
- derived VFD (`float2` + `UChar4Normalized`, stride 12), VPC (`SP_VS_OUT`,
  `SP_VS_VPC_DST`, smooth interpolation), SP/FS output, MRT format and blend
  state;
- two independently written execution paths (decoded packet/VFD path and
  constants-only CPU reference) produce the same frame SHA-256
  `7fd8fa7f...159c04a`;
- non-edge sample `(30,17)` is RGBA `(93,100,117,255)` and BGRA storage dword
  `0xff5d6475`; row-tail sentinels remain intact;
- negative cases cover channel swap, wrong stride, partial mask, wrong slot,
  compiler-eliminated varying, wrong format, and truncated index resource;
- `hardware=false`, `pixels=false`, `gpu_execution_ready=false`,
  `device_access=false`. The evidence is not a GPU draw claim and is not a
  complete device submit context.
- `a5xx-host-cpp-core.json` records the V3.2 fixed-buffer C++ differential:
  all 344 stream dwords equal, decoded/reference frame SHA-256
  `7fd8fa7f...159c04a`, 68 row-tail bytes preserved, 512-dword ring wrap at
  pad index 400/skip 111, atomic capacity refusal, fence timeout quarantine
  and generation/release checks; ASan/UBSan run cleanly. Mesa's direct
  `SS4_DIRECT` inline load and indirect `SS4_INDIRECT` object path remain
  documented as distinct semantics, not a hardware alias rule.

The detailed state and source audit is in
`A540-GPU-V31-COMPILED-SHADER-HOST.md`.

## V3.3 controlled buffers and typed relocation evidence

`a5xx-v33-relocations.json` is emitted by `a5xx_v33_probe.py` and records the
host-only V3.3 layer built over the unchanged V3.2 template:

- fixed V3.2 template digest remains
  `7634d6a3...523b978c` with sequence `0x22220001`;
- six controlled buffers per layout are keyed by handle/generation/offset,
  with page-aligned mapping lengths distinct from exact valid lengths and
  explicit page guards;
- seven typed relocation sites are pinned to actual packet fields:
  target MRT base (dword 100), VS/FS object starts (152/159), VFD fetches
  (302/312 with vertex addend 8 for the second), indexed draw buffer (336) and
  completion fence (341); direct inline VS/FS code payloads `[169,201)` and
  `[205,237)` are never relocation targets;
- layout A changes 14 permitted dwords; layout B changes 13 because its VS
  object low dword is zero, while its VS IOVA exercises a 32-bit carry from
  `0x000000A0_FFFFF000 + 0x1000` to `0x000000A1_00000000`;
- both layouts decode to the same independent BGRA frame SHA-256
  `7fd8fa7f...159c04a`, with row-tail sentinels and `(30,17)` RGBA
  `(93,100,117,255)` preserved;
- missing/duplicate buffer kinds, duplicate handles, page misalignment, guard
  alias, wrong owner, read-only target, truncated valid length, 64-bit
  overflow, missing/duplicate/misplaced/stale relocation, inline-shader
  relocation and truncated templates are rejected; apply is atomic;
- ring wrap at WPTR/RPTR 400 remains a 111-dword pad at index 400, WPTR 344,
  index 511 untouched, and fence completion (IRQ/RPTR vs writeback) remains
  isolated from pixels.

The C++/Python differential remains in `a5xx-host-cpp-core.json`; its
`v33_differential` section pins both layout stream hashes, resolved IOVAs, 14
and 13 changed-dword lists, frame hashes and all negative-case outcomes. The
detailed fd5 packet/state audit and the missing next-stage state checklist are
in `A540-GPU-V33-CONTROLLED-RELOCATIONS.md`.

## V3.4 fixed sysmem-style triangle and encoder-generated relocation evidence

`a5xx-v34-sysmem-stream.json` is emitted by `a5xx_v34_probe.py` and records a
host-only fixed single-target/single-sample/no-depth/no-texture/no-blend stream
in the pinned Mesa 25.0.7 sysmem order:

- V3.3's 344-dword stream and digest are unchanged; the V3.4 template is 549
  dwords with sequence `0x22220001` and nine typed relocation slots generated
  at encode time (`[130,338,345,488,498,523,536,541,546]`);
- restore subset -> sysmem prep (MRT0 active, MRT1-7 zero descriptors, MSAA
  `[0,4]`) -> fixed draw state -> copied V3.1 program/VFD slice (DIRECT inline
  shader bytes unchanged) -> indexed draw -> sysmem flush events -> fence;
- event order is `[25,38,29,28,4]`: invalidate, LRZ flush, color timestamp,
  depth timestamp and `CACHE_FLUSH_TS` fence;
- prefix NOP lengths 1 and 5 produce 551/555-dword streams with all slots
  shifted by +2/+6; stale plans, missing/reordered state, inline-shader slot
  contamination, read-only targets and full/invalid rings are rejected;
- prior-draw pollution (583 dwords) is overwritten by the fixed state block;
  critical final registers and the independent CPU-reference frame recover;
- the layer explicitly claims no IR3 CPU or GPU pixel execution.

`a5xx-host-cpp-core.json` carries the matching `v34_differential` records.

## Hardware and firmware static inventory

- `vendor-kernel.dtb`: `8345201` bytes, SHA-256 `29a50c3e...f532255e1`, 20
  FDTs; selected PVT1 is FDT #3 at offset `1264149`, length `421383`, board ID
  `<8 0 16859 24>`.
- GPU: `kgsl-3d0` at `0x05000000+0x40000`, chip ID `0x05040001`, GIC SPI 300,
  highest bank bit 15, initial pwrlevel 6, 8 power levels, 13 bus cases.
- Clock controllers: shared `GPUCC/GFXCC` mapping at `0x05065000+0x9000`; CX
  GDSC at `0x05066004/08`; GX GDSC at `0x05066094`, domain `0x05065130`, reset
  `0x05066090`.
- SMMU wrapper/provider split: `/soc/qcom,kgsl-iommu` is
  `qcom,kgsl-smmu-v2`; its `gfx3d_user` and `gfx3d_secure` child `iommus`
  phandles resolve to `/soc/arm,smmu-kgsl@5040000` (`qcom,smmu-v2`, phandle
  `0x1b5`, `#iommu-cells=1`).
- Stream ID arguments are `user=0` and `secure=2`; they are not context-bank
  numbers. No verified context-bank mapping is inferred from DT.
- Provider `#global-interrupts=0`; provider `interrupts` contains three specifiers
  decoded through parent GIC `0x1` as SPI `329/330/331` with flags `4/4/1`.
  These are unverified context-IRQ candidates; KGSL's own SPI 300 is separate.
- Provider options: `qcom,skip-init=true`, `qcom,dynamic=true`,
  `qcom,register-save=true`; reset/programming must preserve existing SMMU
  state until ownership is established.
- LineageOS reference `9932c9e387c8e9a82f3ce57b2104216c3ae958bb`: six pinned
  source files verified by SHA-256, including `arm-smmu.c`, `kgsl_iommu.c`,
  `adreno_a5xx.c`, `adreno-gpulist.h`, `msm8998-gpu.dtsi`, and `msm8998.dtsi`.
- ZAP/PAS: `/soc/qcom,kgsl-hyp` is `qcom,pil-tz-generic`, `qcom,pas-id=13`,
  firmware `a540_zap`; the LineageOS path calls `subsystem_get("a540_zap")` and
  the SCM/PAS 13 resume path. The stock DTB has no `memory-region` link from
  this node to the GPU reserved region.
- Reserved GPU region: `0x95600000+0x100000`, `no-map=true`. The LineageOS DTSI
  source uses `0x95200000+0x100000`; the stock vendor DTB value is authoritative
  for the target build.
- OTA: `2583359039` bytes, SHA-256 `6ed7a0c5...b1b4a45acd`; all eight
  `/vendor/firmware` A5xx entries matched the pinned SHA-256 values.

Blockers retained for the next hardware phase:

1. The three provider IRQs are only unverified context-IRQ candidates; actual
   context-bank allocation and CB-to-IRQ mapping occur at arm-smmu attach time.
2. `qcom,skip-init` and `qcom,register-save` mean a new consumer must not reset
   or reprogram SMMU state without proving ownership.
3. PAS 13 / `a540_zap` loading and SCM resume are TrustZone/PIL boundaries and
   are not qualified.
4. No CPU-side hardware access was performed. No GPU power, RPM vote, SMMU
   programming, firmware load, queue submit or pixel test is claimed.


## CPR4/QFPROM read-path qualification (A2b.6)

`20g81-cpr4-fuse-read-path.json` is emitted by `qfprom_read_path_audit.py`.
It pins the PVT1 CPR4 fuse window at `0x00784000+0x1000`, verifies the LineageOS
`9932c9e3` field/read path hashes, and records Hakios
`63fc2b4633bac3af8e57dadab9f5a8d4cb940438` `hakios.adreno.c` as a sibling
`ml_io_map` corrected-fuse precedent only. It keeps
`hardware_read_allowed=false`: XNU mapping/XPU/TZ permission and one-owner/race
freedom for MSM8998 remain unproven. The Android dmesg absence of nonzero
`fuse_corner[N] offset=` lines is recorded as `candidate-zero-from-log-absence`,
not as a hardware fuse value. No raw fuse rows are stored; a future approved
capture must pass `cpr4_fuse_capture.py` and contain only rows 39, 41, 65, 66
and 100.


## A2b.7 ADT resource and pack gate replay

`20g81-a2b7-adt-resource.json` is the minimal description derived and validated
from PVT1 DTB #3 (`0x00784000+0x1000`, rows 39/41/65/66/100, board ID, CPR4
compatible and full vendor DTB SHA-256). It is intended only for the temporary
A2b.7 experimental ADT node, which has no `compatible` or `device_type` driver
matching property.

`20g81-a2b7-adt-replay.json` records the packaging gate replay for the two
A2b.7 builds. The old `c9820de4` package had no resource node and fails with
`missing-resource-node`; the corrected `6d1cfa85` package passes the ADT and
command-line gate while still recording `hardware_execution=false`,
`hardware_access_proven=false`, `writes=0`, and no raw fuse rows. These are
offline metadata checks only; no on-device execution is implied.


`20g81-a2b7-on-device.json` records the compact masked result of the single
authorized A2b.7 run: five reads, `writes=0`, revision 2, limitation 0, init
`7/4/5/4`, force-highest 0, all four offset fields zero, and aging init diff 0.
The COM bridge still reports `blocked` with `access-proof-missing`; no XPU/TZ or
global owner proof was fabricated and `model_input` remains null. Raw COM logs
and the full capture remain outside Git under `img/ab-runs/`.

## A2b.8 QFPROM access-proof boundary

`20g81-a2b8-access-proof.json` is the evidence-backed access bundle derived
from the pinned XNU `8796.141.3` commit
`1b191cb58250d0705d8a51287127505aa4bc0789`, the A2b.7 compact on-device result
and its masked five-row fields. `qfprom_access_proof.py` verifies the seven
source-file hashes, 24 exact source-line assertions and the runtime evidence
hash/counters. It records `mapping_contract=verified-source-contract`,
`runtime_observation=observed-once`, `permission=runtime-observed-only` and
`ownership=unproven`; the bundle stays `blocked` with
`xpu-tz-read-policy-proof-missing`, `read-side-effect-proof-missing` and
`single-owner-quiescence-proof-missing`. It does not store raw fuse rows or
promote the A2b.7 zero offsets into `model_input`.
`20g81-a2b8-access-verification.json` is the CLI recheck of that bundle against
the pinned XNU source and the compact A2b.7 evidence. It records
`source_recheck=verified`, `mapping_contract=verified-source-contract` and the
same three missing-proof blockers; it is not an accepted write or power permit.

## A2b.9 offset sensitivity and power-lease evidence

`20g81-a2b9-offset-experiment.json` compares missing offsets, the A2b.7
observed all-zero offsets and two synthetic nonzero perturbations through the
pinned PVT1/LinageOS CPR4-v2 arithmetic. It reproduces the four Android
open-loop points `586000/668000/802000/964000 uV`, shows that offsets do not
change open-loop voltage or closed-loop enable, and records per-corner target
quotient deltas. The file is explicitly `experimental_only=true`,
`authorization_effect=none`, `write_permit=false` and cannot satisfy the
capture access-proof contract. `20g81-board-inventory.json` now also records
the PVT1 `qcom,cpr-enable`/`qcom,cpr-hw-closed-loop` presence and the KGSL
regulator order `[vddcx,vdd]`.


## A2b.10 main W1/MSS RPM-owner review

`20g81-a2b10-rpm-owner-audit.json` pins GPU commit `448032d1` and 25 exact
source facts across `NativeCheeseburgerInput.cpp`, `CheeseburgerRpmMxCore.h`,
`CheeseburgerRpmOwnerCore.h`, and `CheeseburgerGpuPowerLeaseCore.h`. It records
that the main `w1` probes map and mutate the shared RPM rings directly, send
`rwcx/rwmx vlvl=384` and MSS `swen` requests without a production baseline or
withdrawal path, and do not use `MxVoteManager`. The A2b.10 owner gate makes
W1 selection/ring touch, a second reader/writer, and missing global ownership
proof explicit blockers; the report remains `hardware_access=false` and
`runtime_write_permit=false`.


## A2b.11 shared RPM owner hand-off replay

`20g81-a2b11-shared-rpm-owner.json` pins the A2b.11 owner core and its host
replay regression. It records one private `RpmSingleReaderChannel`, one-shot
production arming, one-shot MX channel hand-off, persistent W1/raw
quarantine, and four fixed expected request frames with values
`128/1/64/0`. It also records the important limitation that two separately
constructed channels can still claim one raw transport, so global
single-reader/writer evidence remains mandatory. The file is offline evidence
only, with `hardware_access=false` and `runtime_write_permit=false`.


## A2b.12 PM8005 provider model

`20g81-a2b12-pmic8005-provider.json` pins the offline
`Pm8005S1ProviderCore` and 13 LineageOS `qpnp-regulator.c` facts for the QPNP
COMMON2 two-byte little-endian mV write, masked bit-7 enable/disable, software
shadow voltage read and FTSMPS2 slew calculation. The report records the
synthetic host sequence (`0x80`, `bc 02`, `f0 02`, `0x00` with `500/6/6 us`
waits), typed write outcomes and the remaining kernel-adapter gaps. It is
`offline-provider-core-only`, `hardware_access=false` and
`runtime_write_permit=false`.


## A2b.13 typed lease/provider integration and SPMI command core

`20g81-a2b13-lease-provider.json` pins the typed provider result, concrete
PM8005 adapter, revised lease bits/rollback handling, and host two-core
mock-bus regression. It also pins the LineageOS `spmi-pmic-arb.c` command
encoding facts for a single PM8005 S1 `0x40/0x41` two-byte `EXT_WRITEL`:
`command=0x0401`, `data=lsb|(msb<<8)`. The report records split-write rejection,
W1/RPM owner exclusion, lane poisoning, and no production PMIC write entry;
all flags remain offline and non-authorizing.

## A2b.14 read-only PM8005 preflight

`20g81-a2b14-readonly-preflight.json` pins the A2b.14 host adapter/core and
the provider read-only change. It records five read callbacks and no write
callbacks, the default-off/explicit-once gate, W1 and prior-probe exclusion,
the seven-command observer path, the exact A2b.4 baseline comparison, and the
SPMI v3 ownership/mapping facts from LineageOS `9932c9e3`. The COM contract
keeps observer read-command MMIO writes distinct from PMIC peripheral writes
and leaves global ownership, separate read owner, actual rail and write
acceptance explicitly unknown. The report is `hardware_access=false`,
`device_run=false`, `runtime_write_permit=false`.

## A2b.14 on-device read-only result

`20g81-a2b14-on-device.json` is the compact masked result of the single
authorized run. The preflight returned `result=ok`: unique APID 1 / PPID
`0x514`, EE0 ownership, FTS426 identity, five capture reads, seven observer
commands, baseline drift 0 and zero PMIC/provider/write-callback writes. The
capture had one post-probe USB sequence gap and one concurrent-log prefix
interleaving on the `probe-lane after` line; the actual COM text still passed
the A2b14 parser. Heartbeats 2..4740 were contiguous with `stage=18 err=0`, and
no kernel fault signatures or `900E` were found. Raw logs remain outside Git;
the compact record keeps voltage/power write permission false and leaves
global owner, actual rail voltage and write acceptance explicitly unknown.

## A2b.15 owner semantics and read-only pre-write audit

`20g81-a2b15-owner-prewrite.json` pins the 18 normalized CB-GA2B14 records,
the observed arbiter version `0x30000000`/features `3`, PVT1 SPMI/PM8005 FDT
facts, 31 LineageOS `spmi-pmic-arb.c` version-ownership facts, and the
non-authorizing pre-write decision. It records that the board dispatches to
`pmic_arb_v3` -> `pmic_arb_ppid_to_apid_v2` + `mode_v1_v3`, so the single raw
ownership-table field is aliased to write/IRQ owner in source (not an
independent read-owner observation), while the v5 map-bit branch is not
selected. The A2b.13 provider binding is blocked by unknown external consumer
state, the lease preflight remains blocked with zero provider/MX/transport
calls, and the evidence keeps `actual-rail-state-unknown`,
`rpm-production-owner-missing`, `w1=0` not global-owner proof and
`authorizes_write=false`. It is offline-only and does not alter historical
A2b.14 evidence or add an image/write path.

## A2b.16 interface correction and external-consumer audit

`20g81-a2b16-external-consumer.json` composes the A2b.15 S1 evidence gate with
the unchanged A2b.13 SPMI emit gate and pins the semantic PVT1 supply chain:
`PM8005 S1 -> CPR4 vdd -> gfx_corner -> {gdsc_gpu_gx, gfxcc, msm-thermal}`,
plus `gdsc_gpu_gx -> kgsl`; `mem-acc` is a separate CPR4 input. The report
states that S1 itself has no proven RPM hardware dependency while the current
A2b.13 implementation still rejects an emit at
`Blocked/RpmOwnerBlocked` (`rpm-owner-or-w1-conflict`). It separates historical
Linux/Android dmesg evidence, current XNU source and unknown vendor UEFI/TZ
handoff; no current XNU runtime consumer or production PM8005 write callback is
found. It also records that PM8005 COMMON2 `get_voltage` is a cached setpoint
and CPR3 `get_voltage` is a corner selector, so no independent actual-rail or
power-good observation exists. The report remains offline-only with
`hardware_access=false`, `runtime_write_permit=false` and no new image.

## A2b.17 rail-read and W1/RPM transport design

`20g81-a2b17-rail-rpm-design.json` records the same-value no-op write counts,
the absence of a platform-proven PM8005 S1 VREG_OK/PGOOD or VADC/RRADC
channel, the VADC/RRADC conversion/config write requirements, and the current
XNU USBIN_V-only RRADC path. It also pins the mainline W1 direct-ring call
sites and the proposed single-owner `RpmTransport` / owner RX dispatch /
Active-Sleep baseline / `SharedRpmOwner` handoff design. All flags remain
offline, non-authorizing and image-free.

## A2b.18 strict RPM RX dispatch core

The pure `CheeseburgerRpmRxDispatchCore.h` implementation and its host
regression are recorded in [A540-GPU-A2B18-RPM-RX-DISPATCH.md](A540-GPU-A2B18-RPM-RX-DISPATCH.md).
It is an offline classifier only; no new evidence JSON or device image is
produced and it is not wired into Native, Wi-Fi or main.
