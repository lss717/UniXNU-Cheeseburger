# AdrenoPM4

Adreno PM4 packet encoding and A740 command helpers.

used by the native GPU submission path.

Build and interface details: [documentation](https://unixnu.com/drivers/adreno-pm4). Component sources and dependencies: [catalog](https://unixnu.com/reference/components).

The fixed-buffer host-only A5xx V0/V1 model lives in `AdrenoA5xxHost.{h,cpp}` and is checked by `scripts/check-adreno-a5xx-host.py`. It has no device or arbitrary physical-address submission path.

`AdrenoA5xxV2.{h,cpp}` adds the fixed V2 clear host model (256x256 RGBA8 and 63x37 non-compact BGRA8) with an independent 64-dword ring, fixed target/blit/marker ranges and Mesa 25.0.7 semantic-difference audit. It remains host-only and has no device submission path.

`AdrenoA5xxV31.{h,cpp}` adds the V3.2 fixed-buffer compiled-shader triangle core: 344-dword stream, 512-dword ring, fixed target/vertex/index/marker/VS/FS ownership ranges, independent decoder and resource ledger. It consumes the embedded words from the pinned A540 AIR/IR3 compile, matches the Python host vector dword-for-dword and frame-for-frame, and remains host-only with no hardware or device submission path.

`AdrenoA5xxV33.{h,cpp}` adds the V3.3 controlled BO layout and typed PM4 relocation core over that same 344-dword template: six handle/generation/offset buffers, seven relocation sites, page-aligned mappings and guards, atomic preflight/apply, and no arbitrary address-patch API. It remains host-only with no device submission path.

`AdrenoA5xxV34.{h,cpp}` adds the V3.4 fixed 549-dword single-target/single-sample sysmem-style triangle template, with encoder-generated typed relocation positions, an independent packet decoder, fixed 1024-dword ring, prefix-shift and prior-state pollution coverage. It retains the V3.3 vector and remains host-only with no device submission path.
