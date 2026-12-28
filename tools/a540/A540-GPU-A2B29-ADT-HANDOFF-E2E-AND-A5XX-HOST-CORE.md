# GPU-A2b.29 and A5xx host core: ADT handoff E2E plus fixed-buffer C++ model

Status: offline host verification only.  No boot image was built or started,
no phone was touched, no GPU/RPM/PMIC/MMIO operation happened, and the two
global RPM ownership gates remain closed.

## 1. A2b.29 real board-to-XNU handoff replay

`tools/a540/a2b29_adt_handoff.py` reads the real
`devices/cheeseburger/board.toml` and compiles the real
`devices/cheeseburger/dts/cheeseburger.dts` with the pinned MSM8998 DTSI when
`dtc` and the feed are available.  The deterministic test substitutes a fixed
chip ID (`0x1122334455667788`) and a fixed 256-byte seed only to make the
offline ADT reproducible.  It passes the generated tree through the actual
DarwinBoot `AdtNode` and `WriteRpmObservation` functions extracted from
`DarwinBoot.c`, then feeds the resulting 184-byte record to the actual XNU
`parseObservation`/`assessHandoff` implementation in
`CheeseburgerGpuA2B26Core.h`.

Inputs:

- board.toml SHA-256 `ba09fc18b0a9eaae90cc99046cf9d65dc24241ce4999fa3a173bb4dfa8783ec9`;
- recompiled hardware DTB SHA-256
  `199fd26a85a8e29fe5a88891d5d069f9ab753311bf44948a5881126e5cf6ce4a`,
  matching the checked-in source-derived fixture;
- cheeseburger.dts SHA-256
  `828b86e392b1e24838991daacbde544ea22ab1fc497e26a0220fb645ac497a1e`;
- generated ADT size 17472 bytes, SHA-256
  `cb1fba8bad750e58a17b8865ebfded5267929397b3a96190c226f8f94a2d268c`;
- unique `/chosen/unixnu,rpm-boot-observation-v1` value at offset `10916`,
  length 184, initially all zero.

Observed byte behavior with the actual code:

- Ordinary boot (`serial=3 cpus=8 gpu-addon=1`): gate false, ADT byte-for-byte
  unchanged, XNU parser result `missing`.
- Exact experiment (`cb-gpu-a2b26=1 w1=0`): gate true; 24 bytes changed, minimum
  changed offset `10916`, maximum `11099`, all within the 184-byte observation
  slot; zero changes outside.  XNU parser returned `ok`, status `0`, target
  `0x778000+0x7000`, one exact covering match, no overflow.
- `cb-gpu-a2b26=1` without `w1`, duplicate `w1=0`, duplicate `cb-gpu-a2b26=1`,
  and a sibling `cb-gpu-a2b24=1`: gate false and byte-identical ADT.
- Nonzero placeholder and a 183-byte placeholder length field are rejected by
  `AdtNode` before any write; rejected output files remain byte-identical.
- Corrupting the last byte of the generated record makes the XNU parser return
  `bad-crc`; the uncorrupted record returns `ok`.
- The final handoff assessment reports `rpm_region_observed=true` and
  `exact_descriptor_observed=true`, but `predecessor_handoff_proven=false` and
  `firmware_global_exclusion_proven=false` (blockers `3040`).  Memory-map
  coverage alone is still not ownership.

Evidence boundary: the executable bridge uses the real DarwinBoot functions
and XNU parser, but the UEFI memory map is a fixed three-descriptor host input
and the random seed/chip ID are deterministic test inputs.  This proves byte
and control-flow behavior of the offline handoff path, not a booted device or
runtime ownership.

## 2. Reusable fixed-buffer A5xx V0/V1 host core

The existing `kits/AdrenoPM4/AdrenoPM4.{c,h}` encoder/decoder is reused for the
actual PM4 packet headers and structural decode.  The new
`AdrenoA5xxHost.{h,cpp}` adds only the missing fixed-buffer V0/V1 model pieces:

- a 16-dword ring with the empty/full sentinel rule and a permanently unwritten
  index 15;
- two fixed model apertures (low `0x1_0000_0000+0x22000` and top window ending at
  `2^64`) with guard-aware first-fit allocation and generation checks;
- a fixed marker-only V1 stream at IOVA `0x2_00001000` and fence `0x12345678`;
- fixed-array completion records with page-writeback authority, IRQ/RPTR
  diagnostics, timeout quarantine, sequence wrap, and generation reopen.

The public core has no allocator, no arbitrary physical address submission path,
no user-submission entry point, and no device/MMIO/ioctl dependency.  It is a
host model only.

`scripts/check-adreno-a5xx-host.py` compiles the C and C++ sources with
ASan/UBSan and compares the C++ output against the independent Python
`a5xx_host.py`/`a5xx_host_probe.py` vectors:

- V0 command words and decode match; fixed digest remains
  `e3257f90670dc9ca7c5f54e26373a3aac19c1bb879385c51e28c12b2fb05fcda`;
- V1 marker words count 6, WPTR 6 and digest remain
  `bf2991689e4bcc6c8a7e92b830fd060cd82f671b13df00f5d5320d7ad39ce5d2`;
- ring one-slot, tail-wrap/dword-15 sentinel, exact-fill and atomic refusal
  match Python;
- low/top IOVA boundaries, guard rejection and 64-bit overflow match Python;
- V1 IRQ/RPTR/writeback steps, timeout quarantine, late writeback, duplicate
  IRQ/writeback, sequence wrap, mismatch recovery and stale-generation reopen
  match Python;
- the machine-readable report is explicitly `hardware=false`, `pixels=false`,
  `device_access=false`, and `hardware_model_only=true`.

V2/V3 clear/triangle fragments remain the reviewed Python host model in
`a5xx_offscreen.py`; this round did not claim C++ or hardware qualification for
those fragments.

## 3. Artifacts

- `tools/a540/a2b29_adt_handoff.py`
- `tests/macos/cheeseburger_rpm_handoff_e2e.cpp`
- `tests/a540/fixtures/cheeseburger-hardware.json`
- `tests/a540/test_cheeseburger_gpu_a2b29.py`
- `tools/a540/evidence/20g81-a2b29-adt-handoff.json`
- `kits/AdrenoPM4/AdrenoA5xxHost.h`
- `kits/AdrenoPM4/AdrenoA5xxHost.cpp`
- `kits/AdrenoPM4/test_a5xx_host.cpp`
- `scripts/check-adreno-a5xx-host.py`
- `tools/a540/evidence/a5xx-host-cpp-core.json`
- `tests/a540/test_a5xx_host_cpp.py`

All are offline tests/models.  They do not authorize power, clocks, resets,
SMMU, firmware loading, RPM traffic, Wi-Fi/Bluetooth/Data changes or GPU
submission.