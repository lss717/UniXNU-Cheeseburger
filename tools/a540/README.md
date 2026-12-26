# A540 native Metal offline qualification

This directory contains the reproducible, non-hardware checks for the OnePlus 5
Adreno 540 path on iOS 16.6.1 build 20G81.  It does not register a Metal device,
touch RPM/Wi-Fi, map GPU registers, load firmware, execute a GPU submission, or
modify CPU desktop defaults.

## Pinned target

[target_20g81.json](target_20g81.json) records the exact input profile:

- OnePlus 5 PVT1 `vendor-kernel.dtb` container hash, board ID, and PVT1 extent
- QuartzCore (`141` modules: `39` vertex, `95` fragment, `7` kernel)
- RenderBox (`47` modules: `18` vertex, `29` fragment)
- QuartzCore #2 `upsample_vert_lpf` and #17 `upsample_frag_lpf`
- Hakios main `63fc2b4633bac3af8e57dadab9f5a8d4cb940438`
- Mesa `mesa-25.0.7` commit `742a20f48c59e8649533c84c4d49dd95b403f5da`
- libdrm `libdrm-2.4.125` commit `76a1e97a9a7c29fa3035bb370d654791bdc23d90`
- Android 10 OTA and the eight `/vendor/firmware` A5xx files

The proprietary OTA, firmware, metallibs, AIR, and build caches are never
committed.  The manifest stores only metadata and SHA-256 values.

## 1. AIR inventory

The three proprietary files remain outside the report.  The tool decodes every
module in temporary files and emits only names, hashes, metadata, and counts.

```sh
python3 tools/a540/air_inventory.py \
  --quartzcore /path/to/QuartzCore.framework/default.metallib \
  --renderbox /path/to/RenderBox.framework/default.metallib \
  --llvm-dis /path/to/llvm-dis \
  --output /path/outside/git/air-inventory
```

Assertions cover the exact library hashes, MTLB section/extent geometry, every
record's wrapper SHA-256 and bitcode SHA-256, the exact 141/47 counts, every
LLVM decode, the `air64-apple-ios16.6.0` triple, function-stage metadata, and
the selected `upsample_*_lpf` interfaces.  The report explicitly leaves NIR,
IR3, hardware, and pixels unqualified.

## 2. A540 gen5 compiler and stage link

`air_ir3_probe.py` builds an isolated Mesa 25.0.7 host compiler from the pinned
Mesa tarball, Hakios patches, and libdrm revision under `--workdir`.  It first
queries the real Freedreno device table for physical ID `0x05040001`, requires
`FD540`/gen 5, and compiles a minimal GLSL-to-NIR-to-IR3 control.  It then reads
the selected QuartzCore and RenderBox bitcode and runs:

1. Hakios AIR frontend -> validated NIR (`air2nir --report/--interface`).
2. Mesa IR3 compiler for chip ID `0x05040001`.
3. Mesa `ir3_link_shaders()` for `upsample_vert_lpf` + `upsample_frag_lpf`.
4. A negative stage-link check with mismatched vertex/fragment inputs.

```sh
python3 tools/a540/air_ir3_probe.py \
  --workdir /path/outside/git/a540-work \
  --output /path/outside/git/a540-ir3-output \
  --quartzcore /path/to/QuartzCore.framework/default.metallib \
  --renderbox /path/to/RenderBox.framework/default.metallib
```

The output directory contains `report.json`, the generated NIR, and IR3
disassembly logs.  Those outputs are local qualification artifacts and are not
committed.

## 3. Board and firmware inventories

The board audit parses the pinned vendor DTB container only:

```sh
python3 tools/a540/board_inventory.py \
  --dtb /path/to/vendor-kernel.dtb \
  --output /path/outside/git/board-inventory.json
```

The firmware audit verifies the pinned OTA, reconstructs the logical ext4
filesystem from `vendor.transfer.list`/`vendor.new.dat`, and hashes the eight
firmware entries without writing them into the report:

```sh
python3 tools/a540/firmware_manifest.py \
  --ota /path/to/OnePlus5Hydrogen_23_OTA_065_all_2012030353_f743fd2428a00.zip \
  --output /path/outside/git/firmware-manifest.json
```

## Committed evidence

[evidence](evidence/README.md) stores the compact AIR module index and the
metadata-only A0/B1 reports produced from the pinned inputs.  The full AIR
inventory, decoded NIR and IR3 disassembly remain local output and are not
tracked by Git.

## Negative tests

```sh
python -m unittest discover -s tests/a540 -p 'test_*.py' -v
```

The tests reject truncated containers, wrong MTLB versions, changed wrapper
hashes, out-of-range module extents, duplicate tags, missing ENDT, bad FDT
magic/counts, duplicate phandles, overlapping transfer ranges, bad ext4
superblocks, and truncated extent records.  The real-input checks still need
the external files described by the manifest.
