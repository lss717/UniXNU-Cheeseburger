# GPU-A2b.1: GX power-up dependency audit, corrected addresses, and unarmed GX sequence model

Status: offline audit and host-only simulation for `cb-gpu-a2b=1`.  A2b proved that a held CX
transaction still sees `GX_GDSCR` with `SW_COLLAPSE=1/PWR_ON=0`, classified as
`gx-sw-collapsed`.  That observation only says no GX request was made.  It
does not prove that nobody owns a vote, that supply is absent, or that GX
power-up failed.  This revision does **not** issue any GX write and no new
GX write is permitted by this document.  A read-only observation is not a
write permit.

## 1. Corrected GPUCC/GFXCC register map

PVT1 `/soc/qcom,gpucc@5065000` and `/soc/qcom,gfxcc@5065000` alias the same
`0x05065000 + 0x9000` window.  The earlier A2b `0x00006090` GPU_GX_BCR value
was wrong; the PVT1 `sw_reset` address is `0x05066090`, and LineageOS
`9932c9e3` `include/dt-bindings/clock/msm-clocks-hwio-8998.h` defines
`GPU_GX_BCR = 0x01090`.

| Name | Offset from GPUCC base | Physical address | Source |
| --- | --- | --- | --- |
| `GPUCC_CXO_CBCR` | `0x1020` | `0x05066020` | LineageOS HWIO header |
| `GPU_CX_GDSCR` | `0x1004` | `0x05066004` | PVT1 `gdsc_gpu_cx` + `clock-gpu-8998.c` |
| `GPU_CX_HW_CTRL` | `0x1008` | `0x05066008` | PVT1 `hw_ctrl_addr` |
| `GPUCC_GFX3D_CMD_RCGR` | `0x1070` | `0x05066070` | LineageOS HWIO header |
| `GPUCC_GFX3D_CBCR` | `0x1098` | `0x05066098` | LineageOS HWIO header |
| `GPUCC_GX_DOMAIN_MISC` | `0x0130` | `0x05065130` | PVT1 `domain_addr` + HWIO |
| `GPU_GX_BCR` | `0x1090` | `0x05066090` | PVT1 `sw_reset` + HWIO |
| `GPU_GX_GDSCR` | `0x1094` | `0x05066094` | PVT1 `base` + `clock-gpu-8998.c` |

The pinned HWIO source is LineageOS commit
`9932c9e387c8e9a82f3ce57b2104216c3ae958bb`, path
`include/dt-bindings/clock/msm-clocks-hwio-8998.h`, SHA-256
`38b29e3327e977d2d8e405ff73d8a856536fd0ef8d9e1c0c44ea32394ac86461`.
`board_inventory.py` now parses the PVT1 bases, derives DTB offsets, compares
all eight addresses against the pinned HWIO/GDSC offsets, and fails on a
mismatch.  `20g81-board-inventory.json` stores the resulting register map.

## 2. PVT1 gfxcc-8998-v2, FMAX tables, and the actual default target

`/soc/qcom,gfxcc@5065000` is `compatible = "qcom,gfxcc-8998-v2"`.  Its
FMAX properties are parsed as follows (`clock-gpu-8998.c:326-380`):

- `qcom,gfxfreq-speedbin0` contains 3-cell rows
  `<frequency_hz gfx_corner mx_level>`.
- `qcom,gfxfreq-mx-speedbin0` contains 2-cell rows
  `<frequency_hz mx_level>` and has the same frequency and MX columns.

The pinned table is:

| Frequency | GFX corner | MX level |
| --- | --- | --- |
| `0` | `0` | `0` |
| `180000000` | `1` | `0x80` |
| `257000000` | `2` | `0x80` |
| `342000000` | `3` | `0x80` |
| `414000000` | `4` | `0x80` |
| `515000000` | `5` | `0x100` |
| `596000000` | `6` | `0x100` |
| `670000000` | `7` | `0x180` |
| `710000000` | `8` | `0x180` |

The first nonzero table row is 180MHz/corner 1/MX 0x80.  It is **only a
table entry**, not a raw value to write.  The stock KGSL default comes from
PVT1 `qcom,initial-pwrlevel = 6`; `pwrlevel@6` is `257000000` Hz, which maps
to FMAX row 2: GFX corner 2 and MX 0x80.  Thus 180MHz is not the current
stock default.  Neither number is a write permit.

`gfx3d_clk_src` has `vdd_class = &vdd_gpucc` with two regulators, so its
`vdd_uv` table records both the CPR4 `gfx_corner` corner and the `vdd_mx`
level.  `gpucc_mx_clk` separately has `vdd_class = &vdd_gpucc_mx`; in PVT1
both `vdd_mx-supply` and `vdd_gpu_mx-supply` resolve to the same
`pm8998_s9_level` regulator.  Both are therefore votes on one shared MX
resource and must go through a **single shared owner**; a GPU driver must not
open a second RPM transport or treat its private request as sole ownership.

## 3. CPR4, PM8005 S1, mem-acc, and shared MX dependencies

PVT1 `/soc/cpr4-ctrl@5061000` is
`compatible = "qcom,cpr4-msm8998-v2-mmss-regulator"` with `reg-names`:

- `cpr_ctrl` = `0x05061000`, size `0x4000`
- `fuse_base` = `0x00784000`, size `0x1000`
- `aging_allowed` = `0x05065204`, size `4`

Its `/thread@0/regulator` is `regulator-name = "gfx_corner"` with
`qcom,cpr-corners = 8`, `qcom,cpr-fuse-corners = 4`,
`qcom,cpr-fuse-combos = 8`, `qcom,cpr-corner-fmax-map = [1, 3, 5, 8]`,
eight `qcom,corner-frequencies` matching the GFX table,
`qcom,mem-acc-voltage = [1, 1, 1, 2, 2, 2, 2, 2]`, a 512-byte target-quotient
array, a 512-byte RO scaling-factor array, and an aging reference corner 8 at
`0x109a00` uV.  `cpr3-mmss-regulator.c` / `cpr3-regulator.c` read on-die
fuses, adjust target quotients, calculate open-loop voltages, run aging, and
program the CPR4 open/closed-loop state.  `cpr3_regulator_set_voltage()`
only stores a corner while the regulator is disabled; `regulator_enable()`
turns on the underlying supply and then updates CPR state.  The actual
calibrated voltage for this part is therefore **not derivable from DTB** and
must not be replaced with a guessed MMIO value.

The CPR4 supplies are:

- `vdd-supply` -> `pm8005_s1` at
  `/soc/qcom,spmi@800f000/qcom,pm8005@5/regulator@1400`,
  `compatible = "qcom,qpnp-regulator"`, `reg = <0x1400 0x100>`,
  `qcom,enable-time = 500` us, 516000..1088000 uV.  This is an **SPMI**
  regulator, not an RPM-SMD regulator.
- `mem-acc-supply` -> `gfx_mem_acc_corner` at `/soc/regulator@1fcf004`,
  `compatible = "qcom,mem-acc-regulator"`, `reg = <0x1fcf004 4>`,
  `acc-sel-l1` bit position 0, size 1, `corner-acc-map = [1, 0]`.

The shared MX target is `/soc/qcom,rpm-smd/rpm-regulator-smpa9/regulator-s9-level`
(`regulator-name = "pm8998_s9_level"`), `qcom,set = <3>`, level range 16..384.
Its parent `/soc/qcom,rpm-smd/rpm-regulator-smpa9` is a
`qcom,rpm-smd-regulator-resource` with `qcom,resource-name = "rwmx"`,
`qcom,resource-id = <0>`, and `qcom,regulator-type = <1>` (SMPS).  The 384
value is an RPM **level**, not 384 uV.  This resource is shared with other
owners, so the GPU path requires a coordinated vote and a matching reverse
vote; it cannot be treated as an exclusive GPU rail.

## 4. Normal GDSC sequence and the one-time probe writes

PVT1 `gdsc_gpu_gx` is `/soc/qcom,gdsc@5066094` with `base=0x05066094`,
`domain_addr=0x05065130`, `sw_reset=0x05066090`, `qcom,retain-periph`,
`qcom,reset-aon-logic`, `qcom,force-enable-root-clk`, and `parent-supply`
pointing to `gfx_vreg`/`gfx_corner`.  It does not set `qcom,skip-logic-collapse`, so
`toggle_logic` is true.  `gdsc_probe()` also clears `HW_CONTROL` and
`SW_OVERRIDE` and programs the GDSCR wait fields once; the LN `gdsc_enable()`
sequence is not valid without that owner state.  The current read-only A2b
value `0x00222001` has wait bits `0x222`, whereas the `gdsc_probe()` default
would program `EN_FEW_WAIT = 8` (`0x282000`); the simulation therefore
tracks `gdscr_init_applied` and rejects `gx-gdscr-wait-unverified` until an
owner proves the probe configuration.  This is not a reason to write GX now.

With that prerequisite, the normal `gdsc_enable()` order is:

1. hold the `core_root_clk` reference (`gfx3d_clk_src`, because
   `force-enable-root-clk` is present);
2. assert the `BLK_ARES` bit 0 of `GPU_GX_BCR` for at least 1 us, then de-assert it;
3. assert `GMEM_RESET` bit 4 on `GPUCC_GX_DOMAIN_MISC` for at least 1 us,
   then de-assert it;
4. clear `GMEM_CLAMP_IO` bit 0;
5. read `GX_GDSCR`; if `HW_CONTROL=1`, return `-EBUSY`;
6. clear `SW_COLLAPSE` (1 -> 0 request), wait 1 us, poll base `PWR_ON` bit 31
   up to the default 100 us (no `hw_ctrl_addr`, no retry);
7. release the temporary root-clock reference.

The disable path is the reverse of the owner order: while the clock is held,
check `HW_CONTROL`, set `SW_COLLAPSE` (0 -> 1 withdrawal), poll `PWR_OFF` for
up to 100 us (GX has no `qcom,no-status-check-on-disable`), set
`GMEM_CLAMP_IO`, then release the root clock.  `kgsl_pwrctrl` wider order is
`pwrrail` (`vddcx` then `vdd`, CX then GX) -> `clk` -> `axi`; its disable path reverses that with
`axi` off, `clk` off, then GX rail and CX rail.  `enable_gfx_crc()` is a
different, one-time probe-time CRC calibration sequence and is not the
normal `gdsc_enable()` request path.

## 5. What is still missing before an actual GX write experiment

The A2b.1 observation `gx-sw-collapsed` only records the no-request state; it
does not prove that nobody owns a vote, that supply is absent, or that a write
is safe.  The earlier claim that the project had only a VERSION/open exchange
was based on the GPU branch's stale W-only fork point (`f25b714a`).  A
read-only check of main `6842d577` found the later W1/X RPM diagnostic in
`drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp` (`w1RpmKvpRequest`,
`w1RpmParseAnswer`, `w1RpmVote`) using the same pinned 14-word layout.  The
`../img/ab-runs/wifi-x-persist/com.txt` sample records `rwcx` and `rwmx`
msg 1/2 with `vlvl=384`, `match=1`, `err=0`.

That observation proves the existing channel accepted two requests.  It does
**not** prove the measured MX voltage, the current shared aggregate, the
`swen` state, sleep-set behavior, or that a withdrawal was accepted.  The old
diagnostic also sets `answered` after any item even when `msg_id` does not
match, so it is not itself a shared-owner completion primitive.  The GPU branch
still has no production RPM owner and must not open a second reader.

The remaining prerequisites are therefore:

1. a single shared `pm8998_s9_level` RPM-SMD `rwmx`/id 0 owner with a
   documented active/sleep baseline, strict `msg_id` completion, and reverse-vote
   path; an accepted request is insufficient until the baseline and rollback
   are observed;
2. a CPR4/PM8005 S1/SPMI plus `gfx_mem_acc_corner` provider chain, including
   on-device fuse words, calibrated PM8005 target voltage, and controller
   programming; DTB corner tables and raw fuse conversion are not an actual
   calibrated voltage;
3. a graphics clock/PLL and GDSC-probe owner for `gfx3d_clk_src` and the
   one-time GDSCR wait/control-field setup.

The first blocker is reported as the first missing input by `CheeseburgerGpuSupplyCore.h`.
Starting from PVT1 facts and no live owners it is
`spmi-bus-owner-missing`; after that are PM8005 S1, CPR4 controller, the four
on-die init-voltage fuses plus revision fuse, CPR4 calibration/programming
owner, a calibrated PM8005 target, `gfx_mem_acc`, shared MX owner/baseline,
`gfx3d_clk_src`, GDSC probe setup, and verified GX GDSCR wait bits.  Each
blocker returns an acquisition method rather than guessing a register value.
`MxVoteManager` is deliberately not wired into the kernel; the current GPU
branch still sends no real RPM request and no GX/PLL/CPR/PMIC/SPMI write.

## 6. A2b.2 shared MX and supply offline core

`CheeseburgerRpmMxCore.h` implements the reusable shared transport boundary
and protocol state machine only.  One `RpmSingleReaderChannel` permits one
claim within that object; that is not proof of global RPM ownership.  A
production caller must pass the one already-existing owner's channel, and the
manager does not open a reader.  It fixes the resource to `rwmx` id 0, keeps
active/sleep and `vlvl`/`swen` cells separate, validates `vlvl=16..384` and
`swen=0..1`, aggregates effective client demands by max, and emits only
changes.  Baselines require authoritative `OwnerBoot` or `OwnerReconciled`
provenance; historical ACKs, `reg->req.param` caches and voltage readbacks are
rejected.  A known 384 baseline with GPU 128 emits zero writes; lower-baseline
apply/withdraw, concurrent changes, invalid values, multi-key preflight,
wrong IDs, malformed and truncated frames, duplicates, rejection, timeout/late
ACK, submit failure, and CX-hold exclusion are covered by host tests.  An
unknown key blocks every key in that transaction instead of allowing a
partial multi-key write.  Timeout or submit failure leaves the resource
`unknown` with no retry or automatic zeroing.  The manager is a production
integration point for an already-created owner, not permission to open one.

`CheeseburgerGpuSupplyCore.h` pins the PM8005 S1 SPMI range/address, CPR4-v2
corner/frequency and fuse-field layout, MSM8998 partial-binning sentinel and
open-loop conversion, mem-acc selector encoding (`1 -> 1`, `2 -> 0` at bit 0),
and the ordered blocker/acquisition model.  Its open-loop conversion is raw
fuse arithmetic, not a final runtime voltage.  These headers are offline-only
until a single production owner, on-device fuses, baseline, and rollback
evidence exist; neither is included by `NativeCheeseburgerInput.cpp`.

## 7. A2b.1 serial and host-only changes

`CheeseburgerGpuA2BCore.h` now models the complete future enable/rollback
sequence in `simulateGxPowerCycle()` and `GxStep`, including the BCR pulse,
AON/GMEM reset, clamp, `HW_CONTROL` checks, `PWR_ON`/`PWR_OFF` waits, reverse
votes, and retained-resource outcomes.  It is pure logic and is **not wired**
to the I/O adapter; `CheeseburgerGpuA2B.h` contains no GX/GFX3D write.
The only MMIO writes remain BIMC_GFX bit 0 (2) and CX GDSCR bit 0 (2), and
no new GX writes are added.

The A2b serial format is split into short lines so the previous 252-byte
chat-line limit cannot truncate the evidence: `gxpre`, `gxon`, and `gxpost`
each report `v=1` and raw `gdscr/rcgr/cbcr`, or `v=0 result=not-read` when
the corresponding read was not performed; CX `cxreq`/`cxwithdraw`/`stage=done`
are separate.  Host tests compute a conservative worst-case length with
32-byte `%s` fields and 20-digit `%llu` fields and require every `CB-GA2B`
line to remain at most 160 bytes.  Hold-period logging remains deferred until
after rollback.
