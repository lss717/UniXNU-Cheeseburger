# 20G81 A540 offline evidence

All JSON files in this directory contain metadata and hashes only.  No AIR
bitcode, metallib, OTA, firmware, kernel image, NIR or IR3 binary is committed.

## AIR inventory

- Result: **188/188 modules decoded and verified**.
- QuartzCore: `141` modules, `39` vertex / `95` fragment / `7` kernel.
- RenderBox: `47` modules, `18` vertex / `29` fragment.
- All decoded triples: `air64-apple-ios16.6.0`; MTLB `VERS=(2,5,3,0)`.
- Input hashes: QuartzCore `dfddb26f...1aa574`, RenderBox `ebc56770...0d7906f`.
- Selected modules:
  - QuartzCore #2 `upsample_vert_lpf`: bitcode `590d0de5...8c5c8030`.
  - QuartzCore #17 `upsample_frag_lpf`: bitcode `22de9a77...ac4f56d0`.
  - RenderBox #0 `plane__vertex`: bitcode `06a19ff3...df0a3d52d`.
  - RenderBox #5 `plane_color_fragment`: bitcode `6b0cd7a0...ec0044a5`.
  - QuartzCore #8 `path_rect_vert_lpf`: bitcode `e614ab7a...e847af42a`.
  - QuartzCore #50 `path_rect_frag_lpf`: bitcode `c6c92ab6...e896093`.
- Tool: macOS x86_64, Python 3.12.16, LLVM 20.1.8 `llvm-dis`.

Source commit used for code: `0ffb7640966f629b321ad75dac3146bbd25e40ca`.

## Gen5 and AIR -> NIR -> IR3

- Host: Linux x86_64 `ai`, Python 3.12.13, Bison 3.8.2.
- Pins: Hakios `63fc2b4633bac3af8e57dadab9f5a8d4cb940438`, Mesa
  `mesa-25.0.7` commit `742a20f48c59e8649533c84c4d49dd95b403f5da`, libdrm
  `libdrm-2.4.125` commit `76a1e97a9a7c29fa3035bb370d654791bdc23d90`, zlib
  `1.3.1`.
- Gen5 query: physical chip `0x05040001` resolves to `FD540`, generation `5`,
  `4` SP cores, highest bank bit `15`.
- TGSI -> NIR -> IR3 control: passed, 32 instruction-like lines, max register 4.
- `upsample_vert_lpf`: AIR reader ok, NIR translated/validated, `88` NIR
  instructions, IR3 disassembly `27` instruction lines, max register `5`.
- `upsample_frag_lpf`: AIR reader ok, NIR translated/validated, `211` NIR
  instructions, IR3 disassembly `70` instruction lines, max register `5`.
- `plane__vertex`: `81` NIR instructions, `24` IR3 instruction lines, max
  register `2`.
- `plane_color_fragment`: `57` NIR instructions, `15` IR3 instruction lines.
- `path_rect_vert_lpf`: `192` NIR instructions, `54` IR3 instruction lines, max
  register `5`.
- `path_rect_frag_lpf`: `36` NIR instructions, `25` IR3 instruction lines.
- Positive stage link: Mesa `ir3_link_shaders()` linked QuartzCore #2 and #17;
  `cnt=3`, `max_loc=8`, slots `32/33/34` at locations `0/4/6`, masks `15/3/3`.
  Assigned IR3 registers `15/19/21`. Vertex binary `256` bytes / `64` dwords,
  fragment binary `640` bytes / `160` dwords.
- Expanded flat path pair: QuartzCore #8 -> #50 linked with `cnt=3`,
  `max_loc=3`, locations `0/1/2`, masks `1/1/1`, registers `21/14/15`.
- RenderBox `plane__vertex` -> `plane_color_fragment` compiled and linked with
  no generic varying inputs (`cnt=0`, `max_loc=0`), as expected for that pair.
- First expanded failure: `plane_color_fragment` was refused because function
  constant 1 had no value.  Fix: `a540_stage_link_probe.c` now obtains the AIR
  function-constant table with `air_module_function_constants()` and passes it
  to `air_to_nir()` (zero defaults, matching Hakios `ir3_compiler`).  The pair
  then compiled and linked.
- Negative stage link: RenderBox #0 -> QuartzCore #17 was refused with
  `missing_vs_outputs=3` (`strict_inputs_have_vs_output=false`).

This qualifies the offline compiler path only. It does not qualify hardware
execution, firmware loading, SMMU ownership, Metal API behaviour or pixels.

## Hardware and firmware static inventory

- `vendor-kernel.dtb`: `8345201` bytes, SHA-256 `29a50c3e...f532255e1`, 20
  FDTs; selected PVT1 is FDT #3 at offset `1264149`, length `421383`, board ID
  `<8 0 16859 24>`.
- GPU: `kgsl-3d0` at `0x05000000+0x40000`, chip ID `0x05040001`, GIC SPI 300,
  highest bank bit 15, initial pwrlevel 6, 8 power levels, 13 bus cases.
- Clock controllers: shared `GPUCC/GFXCC` mapping at `0x05065000+0x9000`;
  CX GDSC at `0x05066004/08`; GX GDSC at `0x05066094`, domain
  `0x05065130`, reset `0x05066090`.
- SMMU v2: `0x05040000+0x10000`, user/secure stream identities `0/2`,
  micro-MMU control `0x6000`, `qcom,gpu-offset=0x48000`, retention enabled.
- Reserved GPU region: `0x95600000+0x100000`, `no-map=true`.
- OTA: `2583359039` bytes, SHA-256 `6ed7a0c5...b1b4a45acd`; all eight
  `/vendor/firmware` A5xx entries matched the pinned SHA-256 values.

Blockers retained for the next hardware phase:

1. The pinned vendor DTB has no SMMU global interrupt property; IRQ routing must
   be resolved before enabling SMMU faults.
2. Firmware load authority and secure/ZAP residency are not yet qualified.
3. No CPU-side hardware access was performed. No GPU power, RPM vote, SMMU
   programming, firmware load, queue submit or pixel test is claimed.
