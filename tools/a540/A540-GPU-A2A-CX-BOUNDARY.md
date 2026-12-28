# GPU-A2a: CX-only GDSC boundary and zero-write decision

Status: source and PVT1 DTB audit for the OnePlus 5 MSM8998 / Adreno 540
target.  This document does not authorize device access, RPM access, a second
RPM transport, a GPU power-on, or any change to the main worktree.

## 1. PVT1 CX GDSC facts

The selected PVT1 vendor FDT is `/soc/qcom,gdsc@5066004` (`gdsc_gpu_cx`).  Its
properties are:

| Property | PVT1 value |
| --- | --- |
| `reg` | `<0x05066004 4>`, `<0x05066008 4>` |
| `reg-names` | `base`, `hw_ctrl_addr` |
| `qcom,gds-timeout` | `<500>` |
| `qcom,no-status-check-on-disable` | present |
| `clock-names`, `parent-supply`, `qcom,enable-root-clk`, `domain_addr`, `sw_reset` | absent |

The base/control word is therefore `0x05066004`; the separate hardware
feedback word is `0x05066008`.  A read of only `0x05066004` is not a complete
CX observation.

The shared GFXCC/GPUCC window is `0x05065000 + 0x9000`.  GPUCC has
`vdd_dig = pm8998_s1_level`; GFXCC has `vdd_gpucc = gfx_corner` (CPR4) and
`vdd_mx`/`vdd_gpu_mx = pm8998_s9_level`.  The CX GDSC node has no explicit
parent-supply and no `core_root_clk` or other clock list.  Its register block
still depends on the `vdd_dig` domain and the GCC GPUCC access clock.

## 2. LineageOS 9932c9e3 driver semantics

The pinned reference files are `drivers/clk/msm/gdsc.c`,
`drivers/clk/msm/clock-gpu-8998.c`, `drivers/gpu/msm/kgsl_pwrctrl.c`,
`drivers/gpu/msm/adreno_a5xx.c`, and `drivers/gpu/msm/adreno.c`.

- `gdsc_probe` maps resource index 0 as `sc->gdscr`, and the named
  `hw_ctrl_addr` as a separate mapping.  It reads `qcom,gds-timeout` into
  `sc->gds_timeout` (default 100, PVT1 says 500) and reads
  `qcom,no-status-check-on-disable` into
  `sc->no_status_check_on_disable`.
- `poll_gdsc_status` uses `hw_ctrl_addr` when present, otherwise `gdscr`, and
  tests bit 31 (`PWR_ON_MASK`).  It performs at most `gds_timeout` reads per
  pass, with `udelay(1)` between non-matching reads.  `gdsc_enable` may do one
  additional 500-read pass after the first timeout when `hw_ctrl_addr` exists;
  this is a bounded maximum of 1000 status reads in that path.
- `gdsc_is_enabled` reads **base** `gdscr` and returns true only when bit 31 is
  set and `SW_COLLAPSE` bit 0 is clear.  Its own comment says that bit 31 can be
  set by a TZ/HYP vote; `SW_COLLAPSE` distinguishes the HLOS request from that
  external state.
- `gdsc_enable` refuses to write when `HW_CONTROL` bit 1 is set, clears only
  `SW_COLLAPSE` bit 0 in the base word, then polls `hw_ctrl_addr` for hardware
  feedback.
- `gdsc_disable` refuses to write when `HW_CONTROL` bit 1 is set, sets
  `SW_COLLAPSE` bit 0, and because PVT1 carries
  `qcom,no-status-check-on-disable`, skips the status poll and waits 100 us.
  Therefore clearing/setting our software bit is verifiable, but **the domain
  being off after our disable request is not guaranteed**.  An external
  TZ/HYP vote or shared-domain consumer can keep the hardware feedback bit set.
- `gdsc_probe` itself clears `HW_CONTROL`/`SW_OVERRIDE` and programs the wait
  fields.  UniXNU has no Linux regulator/GDSC core or equivalent owner for
  those writes, so A2a must not silently assume that probe-established state
  either.

## 3. What `gpu_cfg_ahb`, CXO, and core-bus clocks mean

`clock-gcc-8998.c` keeps `gcc_gpu_cfg_ahb_clk` enabled and documents it as the
clock for all GPUCC register access.  `clock-gpu-8998.c` keeps
`gpucc_cxo_clk` enabled as the root clock for GPUCC RCGs and GDSCs.  Neither
statement proves that `gcc_bimc_gfx_clk`, `gcc_gpu_bimc_gfx_clk`, GFX3D clocks,
or the GPU core bus is active.  A1 already measured this distinction on the
first live boot:

- `gcc_gpu_cfg_ahb = 0x20008001` (on), `gcc_gpu_bimc_gfx = 0x00000001` (on);
- `gcc_bimc_gfx = 0x80000000` (off);
- `gpucc_cxo_cbcr = 0x00000001` (on);
- `gpu_cx_gdscr = 0x00222001` (bit 31 clear, bit 0 set: software-collapsed),
  while `gpu_gx_gdscr` was separately `0x00222001`; A1 did not read the CX
  `hw_ctrl_addr`.

A1's successful GPUCC read therefore proves register-access reachability, not
GPU core/bus readiness.  A2a logs the two bus clocks and the shared access
clock independently.

### One-time CRC path is not a normal enable path

`clock-gpu-8998.c`'s `enable_gfx_crc()` is a probe-time calibration sequence.
It enables `vdd_gpucc`, touches GX reset/domain logic, disables/enables GFX3D
clocks, programs CRC registers, and removes CX/GX votes before returning.  It
is not equivalent to `kgsl_pwrctrl_enable()` and is explicitly not copied into
A2a.

Normal KGSL ordering in `kgsl_pwrctrl.c` is `kgsl_pwrctrl_pwrrail(ON)` (DT
regulator names, `vddcx` then `vdd`), then core/interface clocks, then AXI/bus,
then the A5xx-specific regulator-enable step; disable reverses that sequence.
A2a is only a CX-domain experiment and must not pull GX, GFX3D, clocks, bus,
resets, CPR/PLL, KGSL, SMMU, PAS/ZAP, firmware, or submissions.

## 4. Why this build is zero-write

The write contract is intentionally unqualified in this branch (`f25b714a`
base plus GPU work).  All of these gaps would have to be closed before the
inverse `SW_COLLAPSE` operation could be armed on a real device:

1. **Owner:** there is no regulator/GDSC framework or audited exclusive CX
   owner in UniXNU-gpu.  The base word can reflect a TZ/HYP vote while
   `SW_COLLAPSE` records the software request; the driver comments do not
   provide an ownership lock.
2. **Upstream rail:** `vdd_dig` is supplied by PM8998 S1 through the shared
   RPM path.  A2a is prohibited from opening a second RPM transport or touching
   Q6/Wi-Fi; a readable GPUCC window alone does not prove that rail's vote
   state.  No permitted source provides a verified VDD_DIG owner/status proof.
3. **Rollback:** `qcom,no-status-check-on-disable` means a successful software
   collapse write does not prove power-off.  A shared CX domain may remain
   powered by someone else.  The contract must preserve that distinction and
   never fail or retry on the assumption that shared power must fall.
4. **Core bus separation:** `BIMC_GFX` and `GPU_BIMC_GFX` are independent of
   `GPU_CFG_AHB` and CXO; the first A1 snapshot had `BIMC_GFX` off.  A2a logs
   this as `core-bus-incomplete` and does not launch any core or ID read.
5. **Unmeasured feedback:** A1 did not read `0x05066008`.  A2a adds that
   read-only feedback, but until it is analyzed with an owner/rollback proof it
   cannot authorize a write.

Accordingly the kernel adapter has **no MMIO write call at all**.  It is
default-off, requires `cb-gpu-a2a=1`, exact debug/serial/sinks policy and the
cheeseburger board identity, and refuses to run when `w1` or `cb-gpu-a1` is
active.  It reads only:

- GCC `BIMC_GFX`, `GPU_BIMC_GFX`, `GPU_CFG_AHB`;
- GPUCC `CXO_CBCR`;
- CX `GDSC base` (`0x05066004`) and `hw_ctrl_addr` (`0x05066008`).

It logs `SW_COLLAPSE`, `HW_CONTROL`, `PWR_ON`, `hw_feedback_pwr_on`, the
core-bus state, the unqualified contract fields (`owner`, `vdd_dig`,
`rollback`, `core_bus`), `writes=0`, `recovery=not-needed`, and `first_error`.
The common pure state machine in `CheeseburgerGpuA2Core.h` models the bounded
enable poll (up to 1000 reads), the inverse `SW_COLLAPSE` write, the 100 us
no-status-check settle, and external-vote/hardware-control/timeout/rollback
outcomes, so a future evidence-backed adapter can be reviewed and tested
without adding write code now.

## 5. Chip ID target correction

`adreno.c:672` `adreno_identify_gpu` obtains `0x05040001` by reading the DT
`qcom,chipid` property, not by a hardware register read.  The `0x05040001`
value in the board inventory is therefore an input property and cannot be
reported as a live chip-ID register value.  A2a performs no chip-ID read and
does not guess an offset; future ID/liveness evidence needs an explicitly
documented readable register or another safe proof.

## 6. Future A2a/A2b qualification checklist

Before enabling a real CX write, a separate reviewed change must establish:

- a concrete UniXNU owner/reference-count rule for `gdsc_gpu_cx`, including
  how TZ/HYP external votes are detected or excluded;
- a verified VDD_DIG supply/ownership proof that does not open a second RPM
  path or interfere with Wi-Fi;
- the exact `SW_COLLAPSE`/`HW_CONTROL`/PWR_ON baseline from both CX words,
  including the case where feedback remains on after our vote is released
  (`vote-released-still-on`);
- an explicit rule that GX, CPR, PLL, GFX3D, resets, KGSL, SMMU, PAS 13,
  ZAP, firmware, command submission, and chip-ID reads remain out of scope;
- a separately authorized on-device run and immediate stop conditions.  A
  timeout, hardware-control race, unexpected feedback, or any missing owner
  evidence must leave the old software state restored where possible and never
  retry or escalate.

Until then, A2a is an observation-only diagnostic and must not be described as
having powered the GPU.
