# GPU-A2a.2: same-transaction CX prerequisite sample under a brief BIMC_GFX hold

Status: source + PVT1 DTB audit and pure host-tested design for the OnePlus 5
MSM8998 / Adreno 540 target.  GPU-A2a.2 is default off, debug-only and needs
the explicit boot argument `cb-gpu-a2a2=1`.  It performs one transaction in
one boot: read the GCC/GPUCC state, hold `gcc_bimc_gfx_clk` (GCC + 0x00046040
bit 0) briefly, sample the CX GDSCR (0x05066004) and hw_ctrl (0x05066008)
while the access gates are observed on, then clear our own bit 0 from a fresh
read.  CX is **read-only** in this version: no CX write path is wired into
the kernel adapter.  This document does not authorize device access by itself.

## 1. Owner, upstream and rollback audit (LineageOS 9932c9e3 + PVT1 FDT #3)

### 1.1 Owner of `gdsc_gpu_cx`

PVT1 `/soc/qcom,gdsc@5066004` is `gdsc_gpu_cx` (phandle `0xd5`).  The only
`phandle 0xd5` consumers in the PVT1 vendor DTB are:

- `/soc/qcom,kgsl-3d0@5000000` -> `vddcx-supply = <&gdsc_gpu_cx>`;
- `/soc/arm,smmu-kgsl@5040000` -> `vdd-supply = <&gdsc_gpu_cx>`.

In LineageOS `9932c9e3`:

- `drivers/gpu/msm/kgsl_pwrctrl.c` treats `vddcx` and `vdd` as the KGSL GDSC
  regulators and enables them in `kgsl_pwrctrl_pwrrail(ON)` in the
  `pwrrail -> clk -> axi` order of `kgsl_pwrctrl_enable()`;
- the arm-smmu GPU driver can vote the same `vdd` regulator;
- `drivers/clk/msm/clock-gpu-8998.c` also contains `enable_gfx_crc()`, a
  one-time probe-time calibration path that writes the CX GDSCR
  `SW_COLLAPSE` bit directly (clear to enable, set again at the end) without
  going through the regulator framework.  It is a probe quirk, not a runtime
  owner and not a path to copy;
- `gdsc.c` is a regulator driver only: `gdsc_enable`/`gdsc_disable` are called
  when a consumer calls `regulator_enable`/`regulator_disable`.

UniXNU-gpu has none of those consumers or drivers.  Under our audit only the
A2a.2 diagnostic itself opens `gcc_bimc_gfx_clk`; no other code in this image
writes GCC + 0x00046040.  A TrustZone/HYP vote is not observable from the AP,
so "no other owner" can never be proven in the absolute; it is bounded by the
runtime baseline gate (bit 0 must be 0 and the halt nibble must be 0x8) and by
the observed hw_ctrl feedback used below.

### 1.2 Upstream supply: `regulator_get` is not a vote

- The PVT1 `gdsc_gpu_cx` node has **no `parent-supply`**, no `clock-names`,
  no `domain_addr`, no `sw_reset`, and no `qcom,enable-root-clk` /
  `qcom,force-enable-root-clk`.  In `gdsc.c` `gdsc_probe()` sets
  `init_data->supply_regulator = "parent"` only when `parent-supply` exists,
  so for this node the driver has no parent regulator and no clock;
  `gdsc_enable` therefore has no upstream regulator or clock to enable
  before touching the GDSCR.
- `drivers/clk/msm/clock-gpu-8998.c` calls
  `devm_regulator_get(&pdev->dev, "vdd_dig")` for the GPUCC node and stores
  the handle in `vdd_dig.regulator[0]`.  This is a handle lookup only — it is
  **not a vote** and does not enable the rail.  `vdd_dig` is the `vdd_class`
  used by the GPUCC clock FMAX tables (`VDD_DIG_FMAX_MAP*` / `VDD_DIG_MIN`
  ... `VDD_DIG_HIGH`, e.g. for `rbbmtimer_clk_src` and
  `gfx3d_isense_clk_src`): it constrains the frequency a clock may request,
  not whether the CX GDSC can be toggled.  One therefore cannot conclude from
  the DT `vdd_dig-supply` property that CX needs a new vdd_dig vote.
- The GX/GPUCC rails (`vdd_gpucc` = gfx_corner / CPR4, `vdd_mx` and
  `vdd_gpu_mx` = pm8998_s9_level) belong to `gfx3d_clk_src`, the GPU PLL and
  GX; A2a.2 never touches them and never touches GX, PLL, CPR or RPM.
- `drivers/clk/msm/clock-gcc-8998.c` keeps `gcc_gpu_cfg_ahb_clk` on at probe
  ("used for all GPUCC register access") and also keeps `gcc_bimc_gfx_clk`,
  the `gcc_gpu_bimc_gfx_clk` retain-memory flag and the CXO AO vote.
- What software can check instead is GPUCC *access*: `GPU_CFG_AHB`
  (GCC+0x71004) gates all GPUCC register access, `GPU_BIMC_GFX` (GCC+0x71010)
  is the GPU BImC clock, and `gpucc_cxo_clk` (GPUCC+0x1020) is the root clock
  for all GPUCC RCGs and GDSCs which `msm_gpucc_8998_probe()` keeps enabled.
  A2a/A1 already measured `gpu_cfg_ahb=0x20008001`, `gpu_bimc_gfx=0x00000001`
  and `cxo=0x00000001`; A2a.2 re-reads them inside the same transaction while
  `BIMC_GFX` is held on.

### 1.3 Rollback and `no-status-check-on-disable`

`drivers/clk/msm/gdsc.c`:

- `gdsc_enable` refuses to write while `HW_CONTROL` (bit 1) is set, clears
  `SW_COLLAPSE` (bit 0) on the GDSCR (0x05066004), waits 1 us and polls the
  `hw_ctrl` word (0x05066008) bit 31 (`PWR_ON`) up to `qcom,gds-timeout`
  (PVT1: 500) times with `udelay(1)`; the driver may do one extra 500-pass
  retry when `hw_ctrl_addr` exists.
- `gdsc_disable` refuses to write while `HW_CONTROL` is set, sets
  `SW_COLLAPSE` = 1, and because PVT1 carries `qcom,no-status-check-on-disable`
  it does **not** poll: it waits `TIMEOUT_US` = 100, i.e. 100 us
  (`udelay(TIMEOUT_US)`).  Setting `SW_COLLAPSE=1` proves only that our own
  request was withdrawn; it does not prove the CX domain lost power.  A
  TrustZone/HYP vote or another consumer can keep `hw_ctrl` bit 31 set
  (`released-still-on`), and that is not a failure of our write.
- `gdsc_is_enabled` (used by the regulator core) reads the base GDSCR and
  treats `PWR_ON`=1 with `SW_COLLAPSE`=0 as enabled; its own comment notes
  bit 31 may come from a TZ/HYP vote.

## 2. A2a.2 transaction (kernel adapter `CheeseburgerGpuA2A2.h`)

Default off; `cb-gpu-a2a2=1` only; conflicts with `w1` (any non-zero),
`cb-gpu-a1=1`, `cb-gpu-a2a=1` and `cb-gpu-a2a1=1`; requires the exact
debug=1 / serial=1 / sinks=2 `/chosen/unixnu-log` policy and the
`oneplus,cheeseburger` ADT identity.

For one boot the adapter runs one transaction with a fixed-size `Summary`
record (no heap, no unbounded buffers) and monotonic timing via
`mach_absolute_time()` + `absolutetime_to_nanoseconds()`:

1. **before** (no write): read GCC `BIMC_GFX` (0x46040), `GPU_BIMC_GFX`
   (0x71010), `GPU_CFG_AHB` (0x71004); if `GPU_CFG_AHB` is on, map GPUCC
   read-only and read `CXO_CBCR` (0x1020); if `GPU_CFG_AHB`, `GPU_BIMC_GFX`
   and `CXO` are all on, also read CX GDSCR (0x05066004) and hw_ctrl
   (0x05066008).
2. Baseline `BIMC_GFX` must be off (`bit0=0`, halt nibble `0x8`).  If an
   external holder already has bit 0 set (`already-held`), or the nibble is
   an on value without bit 0 (`baseline-conflict-on`), or anything else/sentinel
   is read (`baseline-unknown`), the transaction issues **no write** and
   reports `result=observed`.
3. **enable write** preceded by a fresh re-read: if the re-read differs from
   the baseline snapshot, abort with `concurrent-change-before-enable`
   (no write).  Otherwise write `baseline | 1` (only bit 0).
4. **bounded enable poll** with no `IOLog` inside the loop: at most 500
   polls and a 2000 us monotonic deadline (the first poll waits 5 us like
   `branch_clk_enable`, later polls 1 us).  A timeout stops the loop and is
   recorded, but the release still runs.
5. **during** (while our bit 0 is set): read GCC `BIMC_GFX`, `GPU_BIMC_GFX`,
   `GPU_CFG_AHB`; if the access gates are observed on, read `CXO` and (with
   all three gates on) CX GDSCR and hw_ctrl.
6. **release**: fresh read of `BIMC_GFX`; clear only our own bit 0
   (`current & ~1`, never the old baseline snapshot) and run a bounded
   release poll (at most 500 polls / 2000 us, no logging inside the loop) to
   classify `restored-off`, `released-still-on`, `release-not-stuck` or
   `uncertain-invalid`.
7. **after**: read GCC/GPUCC/CX again under the same gates.
8. **summary + verdict**: one `CB-GA22 stage=summary ... elapsed_us=...` line
   with before/during/after raw values, posts, writes, reads and
   enable/release/total elapsed microseconds; then
   `CB-GA22 stage=cx-prereq result=ready|blocked first_blocker=... evidence=...`
   and `CB-GA22 stage=done ...`.
9. The only writes in the whole adapter are the two `BIMC_GFX` CBCR writes
   (enable and release); CX and GPUCC remain read-only.

Blocker + evidence mapping in `evaluateCxPrereq()` (the first failing check
wins, and the evidence string says what to read next):

| first_blocker | evidence |
| --- | --- |
| `gpucc-map-failed` | map GPUCC 0x05065000+0x9000 read-only after GPU_CFG_AHB is on |
| `gpucc-access-off` / `-unknown` | read GCC+0x71004 (GPU_CFG_AHB) while BIMC_GFX is held |
| `gpu-bimc-gfx-off` / `-unknown` | read GCC+0x71010 (GPU_BIMC_GFX) |
| `cxo-off` / `-unknown` | read GPUCC+0x1020 (CXO_CBCR) |
| `bimc-gfx-not-on` | read GCC+0x46040 during the hold |
| `cx-read-not-performed` | re-run with GPU_CFG_AHB + GPU_BIMC_GFX + CXO on |
| `cx-sentinel` | read CX GDSCR + hw_ctrl |
| `cx-hw-control` | read CX GDSCR bit1 (HW_CONTROL) |
| `cx-sw-override` | read CX GDSCR bit2 (SW_OVERRIDE) |
| `cx-pwr-on` | read CX GDSCR bit31 (PWR_ON) |
| `cx-sw-collapse-clear` | read CX GDSCR bit0 (SW_COLLAPSE) |
| `cx-hw-feedback-on` | read CX hw_ctrl bit31 |
| `cx-before-not-off-collapsed` | compare before/during CX snapshots |
| `bimc-gfx-not-restored` | read GCC+0x46040 after release; expect 0x80000000 |

Only when all checks pass does `evaluateCxPrereq()` return
`result=ready`; otherwise CX stays read-only and `first_blocker` is the first
missing prerequisite.

## 3. CX single-request state machine (prepared, NOT armed)

`CxRequestMachine` in `CheeseburgerGpuA2A2Core.h` is a pure, host-tested
model of the separate default-off CX single request.  It is **not** wired to
any MMIO in this version; it documents and tests the order required before a
future adapter may be armed:

1. only starts when `evaluateCxPrereq()` reports `ready` (same-transaction
   gates + CX off-collapsed + BIMC_GFX restored afterwards);
2. write `SW_COLLAPSE=0` once (single request; only `SW_COLLAPSE` is changed);
3. poll `hw_ctrl` bit 31 (`PWR_ON`) — bounded by 500 polls and a 2000 us
   deadline; sentinel or timeout stops the wait;
4. re-read the GDSCR before withdrawing: if `HW_CONTROL` is set, never write
   (stop with `blocked-hw-control`); if someone already set `SW_COLLAPSE`,
   issue no further write;
5. withdraw our own request by setting `SW_COLLAPSE=1`;
6. wait the `no-status-check-on-disable` **100 us** settle (no poll), then
   read hw_ctrl: `restored-off` (bit31=0) distinguishes request withdrawal
   from hardware still powered (`released-still-on`, bit31=1).  A write that
   does not stick (`withdraw-not-stuck`) or a sentinel
   (`uncertain-invalid`) ends the model with no retry;
7. `cxReqClockReleaseAllowed()` becomes true only when the machine is `Done`
   and `own_request` is false — the caller must withdraw the CX request
   first, then release the BIMC_GFX bit it opened, never the other way round.

## 4. What A2a.2 proves and does not prove

It can prove, on a live run: GCC/GPUCC/CX register state immediately before,
during and after our own `BIMC_GFX` hold; whether `GPU_CFG_AHB`,
`GPU_BIMC_GFX`, `CXO`, `BIMC_GFX` and the CX off-collapsed baseline all hold
together; the monotonic duration of the enable/release polls and the total
transaction; and whether the CX prerequisite is ready for a separate
single-request experiment.

It does **not** prove: the VDD_DIG rail voltage (only readable through RPM,
which is out of scope), VDD_GPUCC / CPR corners, the GX domain, GPU core
liveness, SMMU/PAS/ZAP ownership, firmware load, command submission or any
Metal/pixel behavior.  No GX, PLL, CPR, RPM, KGSL, Q6, SMMU, PAS, firmware or
chip-ID register is touched.

## 5. On-device expectations and stop conditions

With `cb-gpu-a2a2=1` the COM log uses the `CB-GA22` tag:
`stage=gate` -> `stage=board` -> `stage=resource` -> `stage=before` ->
`stage=enable-write` -> `stage=enable-poll` -> `stage=during` ->
`stage=release-write` -> `stage=release-poll` -> `stage=after` ->
`stage=cx-prereq` -> `stage=summary` -> `stage=done`.
A healthy baseline is `0x80000000`; the expected summary ends with
`writes=2`, a short `elapsed_us`, `recovery=restored-off` and
`first_error=none`; `cx-prereq` is `ready` only if every gate and the CX
off-collapsed baseline were observed in the same transaction.

Stop / do not write on: wrong board, absent exact log policy, any other probe
active, baseline not off, concurrent change before the enable write, a
sentinel/unknown poll value, an enable or release timeout, or a release that
cannot be classified.  Never retry, never widen the write set in the same
boot, and never turn a read-only prerequisite sample into a CX write.