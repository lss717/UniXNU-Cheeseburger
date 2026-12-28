# AdrenoPM4

Adreno PM4 packet encoding and A740 command helpers.

used by the native GPU submission path.

Build and interface details: [documentation](https://unixnu.com/drivers/adreno-pm4). Component sources and dependencies: [catalog](https://unixnu.com/reference/components).

The fixed-buffer host-only A5xx V0/V1 model lives in `AdrenoA5xxHost.{h,cpp}` and is checked by `scripts/check-adreno-a5xx-host.py`. It has no device or arbitrary physical-address submission path.

`AdrenoA5xxV2.{h,cpp}` adds the fixed V2 clear host model (256x256 RGBA8 and 63x37 non-compact BGRA8) with an independent 64-dword ring, fixed target/blit/marker ranges and Mesa 25.0.7 semantic-difference audit. It remains host-only and has no device submission path.
