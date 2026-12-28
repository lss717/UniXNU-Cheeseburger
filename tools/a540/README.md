# A540 native Metal offline qualification

This directory contains the reproducible, non-hardware checks for the OnePlus 5
Adreno 540 path on iOS 16.6.1 build 20G81. It does not register a Metal device,
touch RPM/Wi-Fi, map GPU registers, load firmware, execute a GPU submission, or
modify CPU desktop defaults.

## Pinned target

[target_20g81.json](target_20g81.json) records the exact input profile:

- OnePlus 5 PVT1 `vendor-kernel.dtb` container hash, board ID, and PVT1 extent
- QuartzCore (`141` modules: `39` vertex, `95` fragment, `7` kernel)
- RenderBox (`47` modules: `18` vertex, `29` fragment)
- QuartzCore #2 `upsample_vert_lpf` and #17 `upsample_frag_lpf`, plus the
  expanded path and RenderBox compile/link samples
- Hakios main `63fc2b4633bac3af8e57dadab9f5a8d4cb940438`
- Mesa `mesa-25.0.7` commit `742a20f48c59e8649533c84c4d49dd95b403f5da`
- libdrm `libdrm-2.4.125` commit `76a1e97a9a7c29fa3035bb370d654791bdc23d90`
- The A540-only local Mesa patch `patches/a5xx-air-half.patch`, whose SHA-256
  is pinned in the manifest
- LineageOS reference commit `9932c9e387c8e9a82f3ce57b2104216c3ae958bb`
- Android 10 OTA and the eight `/vendor/firmware` A5xx files

The proprietary OTA, firmware, metallibs, AIR, and build caches are never
committed. The manifest and committed reports contain only metadata and
SHA-256 values.

## 1. AIR inventory

The three proprietary files remain outside the report. The tool decodes every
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
the selected interfaces.

## 2. A540 gen5 compiler, stage link, and full corpus

`air_ir3_probe.py` builds an isolated Mesa 25.0.7 host compiler from the pinned
Mesa tarball, Hakios patches, and libdrm revision under `--workdir`. It then
applies the repository-local `patches/a5xx-air-half.patch` after the pinned
Hakios patches. That patch is not a validator waiver:

- A5xx flat fragment inputs use `ldlv.u32`.  A 16-bit NIR flat input is now
  widened by an explicit full-width load plus `f2f16`/`i2i16`/`u2u16`
  conversion, preserving the A5xx `ldlv` type rule and supplying the half
  destination requested by NIR.
- A5xx VPC outputs have no half/full selector. A 16-bit vertex output is now
  widened numerically (`f2f32`/`i2i32`/`u2u32`) before `end`, so the value sent
  over VPC is f32/s32/u32; the fragment stage explicitly narrows matching
  16-bit flat inputs after `ldlv.u32`.
- A5xx `stib` stores its typed value in source 1; A6xx stores it in source 3.
  The shared `ir3_validate_stib_types()` predicate checks operand position and
  type for both generations and rejects half precision in image base,
  coordinates, and offset. Synthetic positive/negative cases cover f16/u16/s16
  at src1 on gen5 and src3 on gen6.

The tool first queries the real Freedreno device table for physical ID
`0x05040001`, requires `FD540`/gen 5, and compiles a minimal control. It then
runs `air2nir`, the Mesa variant compiler, assembly, and `ir3_link_shaders()`
with these checks:

- real AIR entry name and stage are enforced before IR3 compilation; negative
  wrong-entry and wrong-stage probes must be refused with status 5
- NIR/AIR resources and varyings match in name, slot, width, base type,
  interpolation mode, IR3 component mask, and flat/no-perspective semantics
- stage-link prechecks distinguish declared width, actual consumed components
  (`popcount(compmask)`), and packed VPC `inloc` span. Partial (`0x3`) and sparse
  (`0xb`) masks are accepted only when every bit is within the declared width,
  the packed span fits `total_in`, and packed ranges do not overlap. Empty,
  out-of-width, out-of-range, and overlapping cases are rejected with
  `link.called=false`.
- synthetic stage-link cases record Mesa 25.0.7 `ir3_link_shaders()` results.
  In particular, sparse `0xb` consumes three packed locations but Mesa's
  `util_last_bit` varmask conservatively marks four; the report preserves both
  facts rather than approximating one with the other
- real 16-bit VS/FS pairs come from RenderBox #27/#30 (half) and #18/#21
  (signed int), with a CPU bit-level reference for half, signed, and unsigned
  representative/boundary values. Real disassembly must show `cov.f16f32` /
  `cov.f32f16` and `cov.s16s32` / `cov.s32s16`; hardware value semantics remain
  explicitly unverified
- RenderBox #5 function constant 1 (`i1`) is tested in missing, explicit-zero,
  and explicit-nonzero variants; the report marks every variant as synthetic
  rather than a real CoreAnimation constant and records bits, supplied state,
  and provenance
- the full 188-module corpus runs one isolated subprocess per module and keeps
  the first failure plus raw logs for every failure; counts are reported per
  stage and per phase (`reader`, `nir`, `ir3`, `assemble`)

RenderBox #43 `resolve_color_fragment` exposes two AIR names (`image_tex` and
`packed_tex`) aliasing image index 0.  That is an AIR alias, not a duplicate
binding: NIR has one storage image at that binding, so the probe validates the
binding exists and does not invent a duplicate-resource failure.

```sh
python3 tools/a540/air_ir3_probe.py \
  --workdir /path/outside/git/a540-work \
  --output /path/outside/git/a540-ir3-output \
  --quartzcore /path/to/QuartzCore.framework/default.metallib \
  --renderbox /path/to/RenderBox.framework/default.metallib
```

The output directory contains `report.json`, `corpus.json`, failure logs, and
local NIR/IR3 disassembly. Those outputs are qualification artifacts and are not
committed. `max_half_reg=-1` is Mesa's sentinel for a variant that uses no half
registers; it is not an unsigned register occupancy of 255.

## 3. Board and firmware inventories

The board audit parses the pinned vendor DTB container only. It resolves the
`gfx3d_user`/`gfx3d_secure` `iommus` phandles to the SMMU provider, keeps KGSL
and provider IRQs separate, and optionally verifies the pinned LineageOS source
snapshot used for the software-path reference:

```sh
python3 tools/a540/board_inventory.py \
  --dtb /path/to/vendor-kernel.dtb \
  --lineage-dir /path/outside/git/lineage-9932c9e3 \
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

The host-side offscreen command-stream and resource-boundary test design is in
[A5XX-OFFSCREEN-HOST-PLAN.md](A5XX-OFFSCREEN-HOST-PLAN.md). The read-only
boundary audit for the four unsupported tile kernels and the mainline Wi-Fi
X/Z/AA state is in
[A540-QC72-75-WIFI-CROSSCHECK.md](A540-QC72-75-WIFI-CROSSCHECK.md). The A2a CX-only GDSC owner/rollback audit is in [A540-GPU-A2A-CX-BOUNDARY.md](A540-GPU-A2A-CX-BOUNDARY.md); it records the PVT1 `base`/`hw_ctrl_addr` split, `gds-timeout=500`, no-status-check disable semantics, and why this branch keeps the A2a hardware path zero-write. The GPU-A2a.1 one-register GCC BIMC_GFX branch-clock audit, Linux `clock-local2.c` semantics and bounded reversible state machine are in [A540-GPU-A2A1-BIMC-GFX-CLOCK.md](A540-GPU-A2A1-BIMC-GFX-CLOCK.md). The A2a.2 one-transaction CX prerequisite sample under a brief BIMC_GFX hold (owner/upstream/rollback audit, read-only CX, CB-GA22) is in [A540-GPU-A2A2-CX-PREREQ.md](A540-GPU-A2A2-CX-PREREQ.md). The A2a.3 independent default-off single reversible CX request experiment (deadline-first late-on, live admission vs post-release acceptance, explicit withdrawal state, retained resources) is in [A540-GPU-A2A3-CX-SINGLE-REQUEST.md](A540-GPU-A2A3-CX-SINGLE-REQUEST.md). The A2b read-only GX/GFX3D state probe under a held CX (first GX power-up blocker audit) is in [A540-GPU-A2B-GX-FIRST-BLOCKER.md](A540-GPU-A2B-GX-FIRST-BLOCKER.md); the same document records the A2b.2 pure shared `rwmx`/MX protocol manager and PM8005/CPR4/mem-acc offline model (no runtime RPM or supply wiring); [A540-GPU-A2B3-PM8005-VISIBILITY.md](A540-GPU-A2B3-PM8005-VISIBILITY.md) records the default-off PM8005 S1 SPMI mapping/ownership and optional TYPE/SUBTYPE observer diagnostic. The A2b.4 read-only COMMON2 snapshot and CPR4 v2 offline calculation are in [A540-GPU-A2B4-PM8005-SNAPSHOT-CPR4.md](A540-GPU-A2B4-PM8005-SNAPSHOT-CPR4.md). The A2b.5 CPR4 calibration-input import/read-path audit and the Android dmesg source are in [A540-GPU-A2B5-CPR4-CALIBRATION.md](A540-GPU-A2B5-CPR4-CALIBRATION.md). The A2b.6 QFPROM read-path reference/qualification and the masked five-row capture contract are in [A540-GPU-A2B6-QFPROM-READ-PATH.md](A540-GPU-A2B6-QFPROM-READ-PATH.md); `qfprom_read_path_audit.py` emits [evidence/20g81-cpr4-fuse-read-path.json](evidence/20g81-cpr4-fuse-read-path.json), and `cpr4_fuse_capture.py` validates a future synthetic/approved capture without accessing hardware or storing raw fuse rows. The A2b.7 default-off read-only five-row probe contract, PVT1-derived `/chosen/unixnu-gpu-qfprom-a2b7` ADT resource gate, and static/host evidence are in [A540-GPU-A2B7-QFPROM-READ-PROBE.md](A540-GPU-A2B7-QFPROM-READ-PROBE.md); `scripts/a2b7-adt-resource.py` derives/replays the minimal resource description and `cpr4_com_bridge.py` bridges decoded COM fields to the capture validator without inventing access proof. The pure-Python
`a5xx_host.py` V0/V1 implementation covers independent PM4 header decoding,
LineageOS-matched ring allocation (empty/full sentinel and fixed final dword
kept separate), guarded 64-bit IOVA generations, event-write completion words,
and timeout/quarantine/reopen completion state. `a5xx_host_probe.py` emits the
committed V0/V1 evidence, and `a5xx_numeric.py` models only the CPU 16-bit value
contract. `a5xx_offscreen.py` implements the host V2 fast-clear fragments and
V3 indexed-triangle model from the pinned A5xx register layout, including a
63x37 non-compact BGRA8 target with row-tail sentinels. `a5xx_offscreen_probe.py`
emits separate CPU-reference and decoder-driven images and proves a simulated
fence never fills pixels. `kits/AdrenoPM4/AdrenoA5xxHost.{h,cpp}` carries the fixed-buffer V0/V1 model
and `AdrenoA5xxV2.{h,cpp}` carries the two fixed V2 clear cases into reusable
no-device C++ cores, checked differentially against the Python vectors by
`check-adreno-a5xx-host.py`. The V2 Mesa audit and the deliberate host-golden
differences are recorded in
[A540-GPU-A5XX-V2-CLEAR-HOST-CORE.md](A540-GPU-A5XX-V2-CLEAR-HOST-CORE.md).
`v3_shader_probe.py` compiles the project-authored `shaders/v31_attr_vs.ll` and
`shaders/v31_interp_fs.ll` through the pinned AIR full chain and records the
real A540 variant/link/binary evidence in
[evidence/20g81-v3-program.json](evidence/20g81-v3-program.json).
`a5xx_v31.py`/`a5xx_v31_probe.py` add the fixed 63x37 BGRA8 V3.1 host model,
with exact IR3 loads, VFD/VPC/SP state, object-address and resource-ownership
checks, independent CPU reference, fence isolation and negative tests; V3.2
adds the fixed-buffer C++ core `kits/AdrenoPM4/AdrenoA5xxV31.{h,cpp}` and
Python-vs-C++ differential under ASan/UBSan. V3.3 adds the controlled BO
table and typed PM4 relocation model in `a5xx_v33.py` / `AdrenoA5xxV33.{h,cpp}`
with two deterministic layouts, page/guard/alias checks, atomic preflight and
64-bit carry/overflow coverage. V3.4 adds a fixed sysmem-style 549-dword
template and encoder-generated typed positions in `a5xx_v34.py` /
`AdrenoA5xxV34.{h,cpp}`, including prefix-shift, prior-state pollution and
independent packet-decode tests; the detailed audits are
[A540-GPU-V31-COMPILED-SHADER-HOST.md](A540-GPU-V31-COMPILED-SHADER-HOST.md)
and
[A540-GPU-V33-CONTROLLED-RELOCATIONS.md](A540-GPU-V33-CONTROLLED-RELOCATIONS.md).
The legacy V3 solid-color model remains unchanged.
These are reviewed host models, not a claim of a complete GPU execution context
or hardware pixels; none of the modules access a device. The A2b.29
board-to-DarwinBoot-to-XNU ADT handoff replay and the C++ V0/V1 verification
are recorded in
[A540-GPU-A2B29-ADT-HANDOFF-E2E-AND-A5XX-HOST-CORE.md](A540-GPU-A2B29-ADT-HANDOFF-E2E-AND-A5XX-HOST-CORE.md).

The A2b.8 evidence-backed QFPROM access qualification is in
[A540-GPU-A2B8-QFPROM-ACCESS-PROOF.md](A540-GPU-A2B8-QFPROM-ACCESS-PROOF.md).
`qfprom_access_proof.py` pins the XNU 8796.141.3 read-only/inhibit-cache mapping
contract and binds the A2b.7 runtime observation, but still requires separate
reviewed evidence for XPU/TZ read policy, read side-effect freedom and
owner/quiescence. Bare permission/owner booleans are rejected. The A2b.7 values
remain blocked and are not CPR4 or power-write authority.

The A2b.9 CPR4 offset sensitivity experiment and GX supply-lease state-machine
work is in [A540-GPU-A2B9-OFFSET-AND-POWER-LEASE.md](A540-GPU-A2B9-OFFSET-AND-POWER-LEASE.md).
`a2b9_offset_experiment.py` keeps the A2b.7 bridge blocked while comparing
missing, zero and perturbed offset cases per GFX corner; the output is
experimental only and cannot enter the capture/authorization path.
`CheeseburgerGpuPowerLeaseCore.h` adds the missing transaction coordinator for
the PM8005 S1 -> CPR4 gfx_corner -> mem-acc -> shared MX/rwmx -> root-clock
dependency order, using the existing `MxVoteManager` and injected offline
providers, with reverse rollback and retained-resource outcomes.

The A2b.10 shared-RPM ownership review is in
[A540-GPU-A2B10-RPM-OWNER-BOUNDARY.md](A540-GPU-A2B10-RPM-OWNER-BOUNDARY.md).
It pins the main `w1RpmOpen`/`w1RpmVote` direct-ring diagnostic, the MSS GCC
clock requests, and the A2b.9 single-owner/MX assumptions. The new
`CheeseburgerRpmOwnerCore.h` is a default-deny offline admission gate: a local
`RpmSingleReaderChannel` claim, a W1 raw probe, a second reader/writer, an
unbound transport, missing RX dispatch, or non-quiescent rings block the power
lease before any provider or MX step. It is not a production RPM owner and
does not authorize a second channel.

The A2b.11 hand-off core is in
[A540-GPU-A2B11-SHARED-RPM-OWNER-CORE.md](A540-GPU-A2B11-SHARED-RPM-OWNER-CORE.md).
`CheeseburgerSharedRpmOwnerCore.h` owns one private `RpmSingleReaderChannel`,
installs production ownership at most once after all A2b.10 evidence passes,
and hands the channel to `MxVoteManager` only once. W1 raw selection or ring
touch latches quarantine; the raw transport is never exposed. The host replay
uses four fixed wire vectors (`128/1/64/0`) and is not a production transport.

The A2b.12 PM8005 S1 provider core is in
[A540-GPU-A2B12-PMIC8005-PROVIDER.md](A540-GPU-A2B12-PMIC8005-PROVIDER.md).
`CheeseburgerPmic8005ProviderCore.h` is callback-only: it validates the
FTS426/COMMON2 baseline, models the masked enable/disable bit and one two-byte
little-endian mV voltage write, checks pre-state/readback, applies the pinned
500 us enable and slew waits, and latches a fault on conflicts/unknown writes.
It does not implement SPMI or PMIC access and is not wired into the kernel.

The A2b.13 typed integration and SPMI command model is in
[A540-GPU-A2B13-TYPED-LEASE-SPMI.md](A540-GPU-A2B13-TYPED-LEASE-SPMI.md).
Provider callbacks now carry structured write effect, verification, ownership
and rollback permission. `SupplyLeaseMachine` separates PM8005 enable/voltage
bits and retains unsafe writes/verification/timing conflicts without automatic
rollback. The SPMI command core encodes only one `0x40/0x41` two-byte
`EXT_WRITEL` (`command 0x0401`, `data=lsb|(msb<<8)`), rejects split one-byte
writes, and gates on the existing single SPMI owner, shared lock/lane and
A2b.10 RPM/W1 exclusion. It has no production write entry.

The A2b.14 read-only PM8005 preflight is in
[A540-GPU-A2B14-READONLY-PREFLIGHT.md](A540-GPU-A2B14-READONLY-PREFLIGHT.md).
`CheeseburgerGpuA2B14.h` is the first kernel adapter that reuses `PmicButtons`
and its shared lock/lane to bind only the five provider read callbacks, with
all write callbacks null; it snapshots the actual APID/PPID/ownership and
consumer lanes, checks FTS426 identity, runs `provider.capture()`, compares the
new-boot snapshot with the A2b.4 baseline and emits an explicit
observable-vs-unknown COM contract. It never arms the provider, writes PMIC
registers, opens RPM or sends a vote; `w1` and all earlier GPU probes are
suppressed while it is selected.

The A2b.15 owner-semantics and read-only pre-write audit is in
[A540-GPU-A2B15-OWNER-PREWRITE.md](A540-GPU-A2B15-OWNER-PREWRITE.md).
`CheeseburgerGpuA2B15Core.h` resolves the board's observed `0x30000000` SPMI
v3 branch separately from the raw ownership field, replays the exact 18
A2b.14 records and feeds the resulting local owner/baseline observations into
the A2b.13 provider and lease preconditions without writing hardware. The
actual decision keeps global ownership, external consumers, RPM sharing and
actual rail state unknown; the first missing S1 evidence is external consumer
state, not `w1=0` or `enable=0`.

The A2b.16 interface correction and external-consumer audit is in
[A540-GPU-A2B16-INTERFACE-AND-EXTERNAL-CONSUMERS.md](A540-GPU-A2B16-INTERFACE-AND-EXTERNAL-CONSUMERS.md).
`CheeseburgerGpuA2B16Core.h` composes the A2b.15 S1 evidence gate with the
unchanged A2b.13 SPMI emit gate over the same inputs. It distinguishes the
SPMI-only S1 hardware path from the current implementation's extra RPM/W1
exclusion, and the host test proves that local S1 readiness without RPM owner
evidence still stops at `Blocked/RpmOwnerBlocked` with zero callbacks. A new
semantic `*-supply` reverse lookup yields the PVT1 chain
`PM8005 S1 -> CPR4 -> gfx_corner -> {gdsc_gpu_gx, gfxcc, msm-thermal}` and
`gdsc_gpu_gx -> kgsl`; mem-acc is a separate sibling input. The audit separates
historical Android evidence, current XNU source/runtime, and unknown firmware
handoff. It finds no independent actual-rail measurement, so no new diagnostic
image is justified.

## Committed evidence

[evidence](evidence/README.md) stores the compact AIR module index and the
metadata-only A0/B1 reports produced from the pinned inputs. The full AIR
inventory, decoded NIR and IR3 disassembly remain local output and are not
tracked by Git.

## Negative tests

```sh
python -m unittest discover -s tests/a540 -p 'test_*.py' -v
```

The tests reject malformed MTLB/bitcode containers, wrong pins, bad FDT/
phandle/cell/interrupt records, overlapping firmware extents, and truncated
ext4 data. They also pin the local Mesa patch, stage-link negative cases,
function-constant provenance, corpus counts, and the static SMMU/LineageOS
inventory. The real-input checks still need the external files described by
the manifest.

The A2b.17 rail-read and W1/RPM transport design audit is in
[A540-GPU-A2B17-RAIL-READ-AND-RPM-TRANSPORT.md](A540-GPU-A2B17-RAIL-READ-AND-RPM-TRANSPORT.md).
It pins the same-value `NoChange` path: the provider performs zero bus writes
and the A2b.13 lease performs only enable/disable writes, never a voltage pair.
It finds no VREG_OK/PGOOD binding or VADC/RRADC channel for PM8005 S1; the
existing XNU RRADC path is USBIN_V-only and needs trigger/continuous writes.
No PM8005 rail-read or write experiment is justified. The remaining work is an
independent mainline W1/RPM single-transport design: one ring/IRQ owner, one
RpmTransport, owner-only handshake and RX dispatch, authoritative Active/Sleep
baseline capture, and one SharedRpmOwner/MxVoteManager handoff for Wi-Fi and
future GPU clients. No Wi-Fi or mainline code is changed here.

The follow-up pure RX dispatcher implementation is in
[A540-GPU-A2B18-RPM-RX-DISPATCH.md](A540-GPU-A2B18-RPM-RX-DISPATCH.md).
`CheeseburgerRpmRxDispatchCore.h` classifies one already-owner-supplied raw RPM
frame: version/open handshake frames are identified strictly, `cmd=9/12` chunks
remain `DataChunk` unless a final `cmd=9` chunk passes `parseRpmReply`, and all
malformed/truncated/open-name/id mismatches fail closed. It has no MMIO, TX/RX
index, IRQ or tail-commit code and is not wired into Native or Wi-Fi.


The A2b.23 isolated handshake preparation is in
[A540-GPU-A2B23-RPM-HANDSHAKE-PREP.md](A540-GPU-A2B23-RPM-HANDSHAKE-PREP.md).
It removes the shared static diagnostic MMIO context in favor of a scope-owned
context, unbinds before mapping release, and exercises the same template in a
host re-entry/old-handle/cross-poll-handshake regression. It also suppresses
the old `w1=18` common side paths (Wi-Fi kext loading, SMEM/GCC reads and
service enumeration) so the selected experiment is limited to the RPM TOC/ring,
IRQ doorbell and VERSION/OPEN frames. This is a queue-mutating diagnostic, not
a read-only or production write path; no on-device result is claimed here.


The A2b.24 generation handoff and handshake-only gate is in
[A540-GPU-A2B24-GENERATION-AND-HANDSHAKE-GATE.md](A540-GPU-A2B24-GENERATION-AND-HANDSHAKE-GATE.md).
It closes the `enableProduction(false/true)` generation hazard by rejecting
unresolved requests, non-empty queue snapshots, pending replies, active
reassembly and unknown publishes before any true generation reset, while
preserving same-generation temporary remap.  The new
`RpmSessionRole::ProductionHandshake` keeps VERSION/OPEN/ACK available but
gives no resource-submit lease and rejects non-handshake frames below the
caller.  The Native `cb-gpu-a2b24`/`w1=0` gate is default-off and exclusive with
all sibling probes.  A2b.25 below splits handshake admission into local-owner,
predecessor, mapping and firmware-global evidence; the real path now stops at
`predecessor-unproven` with zero MMIO, and no image is admitted by this work.


The A2b.25 injected handshake scheduler and ring-owner audit is in
[A540-GPU-A2B25-HANDSHAKE-SCHEDULER-AND-RING-OWNER.md](A540-GPU-A2B25-HANDSHAKE-SCHEDULER-AND-RING-OWNER.md).
`RpmHandshakeOnlyRunner` is the stepped VERSION/OPEN engine used by the Native
Run path and fake-MMIO replay; it claims the existing `w1RpmOwnerSession`
access slot, checks dirty queues before the first TX, rejects stale ACKs,
times out before extra MMIO, unbinds/closes in order, and never exposes a
resource-submit lease.  The gate separates local XNU claim, predecessor
handoff, mapping/IRQ lifetime and firmware-global exclusion from the separate
Active/Sleep `rwmx` vote baseline.  Predecessor and firmware-global evidence
remain false, so Native still stops at zero MMIO; no new image is admitted.

The A2b.26 RPM boot-handoff and firmware-exclusion audit is in
[A540-GPU-A2B26-RPM-HANDOFF-EVIDENCE.md](A540-GPU-A2B26-RPM-HANDOFF-EVIDENCE.md).
It records that XBL statically loads RPM firmware and names the
`0x00778000+0x8000` message-RAM resource, while TZ contains actual
`rpm`/`rpm_requests` instruction references and therefore remains a possible
secure-world client.  Neither `predecessor_handoff_proven` nor
`firmware_global_exclusion_proven` can be set.  A new passive UEFI capture
publishes a 184-byte same-boot memory-map observation under
`/chosen/unixnu,rpm-boot-observation-v1`; the default-off `cb-gpu-a2b26=1`
XNU replay parses it with CRC/shape checks and logs `fdt=1 mmio=0 writes=0`.
The memory map is descriptive and cannot open either global gate.

The A2b.27 RPM boot-chain correction and ring ownership audit is in
[A540-GPU-A2B27-RPM-BOOT-CHAIN-AND-RING.md](A540-GPU-A2B27-RPM-BOOT-CHAIN-AND-RING.md).
It shows that `loader = "firmware"` leaves `Entry->Dtb` NULL and DarwinBoot
reads the payload `.adt`, so the A2b26 application-side capture was removed.
The same-boot UEFI map observation now lives in DarwinBoot immediately before
`ExitBootServices`, writes only the 184-byte `/chosen` placeholder when
`cb-gpu-a2b26=1 w1=0` is explicitly selected, and targets the active
`0x778000+0x7000` PVT1 msram with TOC at `0x6f00`.  The AP-side writer pair is
`tx.write_index` at `0x778204` and `rx.read_index` at `0x778900`; XBL's
`0x8000` reservation, TZ's same-name references and memory-map coverage still
do not prove handoff or same-ring exclusion.


The A2b.31 follow-up audit is in
[A540-GPU-A2B31-UEFI-MAP-AND-RPM-HANDOFF.md](A540-GPU-A2B31-UEFI-MAP-AND-RPM-HANDOFF.md).
It separates the A2b.30 v2 receipt (pass), final UEFI map coverage (miss), and
ownership (unknown).  The actual FD table entry is `0x778000+0x8000` non-runtime
MMIO; `CoreGetMemoryMap` omits it, so `matches=0` is expected.  The report also
checks the 48-byte descriptor stride with the production correlated writer and
records that A2b.23's final XNU `w1RpmOpen(4)` `done`/`bound=0` log cannot prove
firmware predecessor release or global single-writer ownership.
