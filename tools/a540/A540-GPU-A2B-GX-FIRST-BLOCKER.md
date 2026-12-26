# GPU-A2b: first real GX power-up blocker and read-only GX/GFX3D probe

Status: source audit + independent default-off probe (`cb-gpu-a2b=1`, log tag
`CB-GA2B`).  A2b reuses the proven A2a.3 single reversible CX transaction and,
only while the CX `hw_ctrl` power feedback is ON, **reads** three GPUCC GX /
GFX3D words.  It never writes GX, GFX3D, PLL, CPR, RPM, reset or clamp; GX/ID
reads are not part of this probe.  This document does not authorize device
access by itself.  A read-only observation is **not a write permit**.

## 1. PVT1 FDT #3 (vendor DTB) and LineageOS 9932c9e3 facts

`gdsc_gpu_gx` (`/soc/qcom,gdsc@5066094`, phandle `0x1b3`):

| Property | PVT1 value |
| --- | --- |
| `reg` / `reg-names` | `base` = `0x05066094`, `domain_addr` = `0x05065130`, `sw_reset` = `0x05066090` |
| `qcom,retain-periph` | present |
| `qcom,reset-aon-logic` | present |
| `clock-names` / `clocks` | `core_root_clk` = `&clock_gfx clk_gfx3d_clk_src` (gfx3d_clk_src) |
| `qcom,force-enable-root-clk` | present |
| `parent-supply` | phandle `0x2c` = CPR4 `gfx_corner` (`gfx_vreg`) |
| `qcom,no-status-check-on-disable`, `qcom,gds-timeout`, `hw_ctrl_addr` | absent (defaults apply) |

`kgsl-3d0` is the only consumer of `gdsc_gpu_gx`: `vdd-supply = <&gdsc_gpu_gx>`
(and `vddcx-supply = <&gdsc_gpu_cx>`), `regulator-names = "vddcx", "vdd"`.
`gdsc_gpu_gx` is not referenced by any other node.

GPUCC `gfxcc` (`0x05065000 + 0x9000`) carries `vdd_gpucc-supply` = CPR4
`gfx_corner` (`gfx_vreg`), `vdd_mx-supply` and `vdd_gpu_mx-supply` =
`pm8998_s9_level` (MX rail), plus `qcom,gfxfreq-speedbin0` /
`qcom,gfxfreq-mx-speedbin0` FMAX tables.  `clock-gpu-8998.c`:

- `gfx3d_clk_src` (RCG) has `vdd_class = &vdd_gpucc`, `force_enable_rcgr = true`;
  `gpucc_gfx3d_clk` is the branch from it; `gpucc_mx_clk` and the GPU PLL use
  `vdd_gpucc_mx` (CPR4/MX); `rbbmtimer`/`isense` use `vdd_dig` FMAX classes.
- `msm_gfxcc_8998_probe()` gets `vdd_gpucc`, `vdd_mx`, `vdd_gpu_mx` regulators
  (regulator_get only), then calls `enable_gfx_crc()`.
- `enable_gfx_crc()` is a one-time probe-time CRC calibration: rate set →
  clear CX `SW_COLLAPSE` → `udelay(10)` → `regulator_enable(vdd_gpucc)` →
  toggle `GPU_GX_BCR` (0x05066090) and `GPUCC_GX_DOMAIN_MISC` (0x05065130)
  reset bits → clear GX `SW_COLLAPSE` (0x05066094) → enable `gpucc_gfx3d_clk`
  → CRC register writes → disable clock → set GX `SW_COLLAPSE` → clamp IO →
  `regulator_disable(vdd_gpucc)` → set CX `SW_COLLAPSE`.  It is **init code,
  not the normal request path** and is not copied by A2b.

`drivers/clk/msm/gdsc.c` normal request path (`gdsc_enable`/`gdsc_disable`)
for GX (has no `hw_ctrl_addr`; `qcom,gds-timeout` absent so default
`TIMEOUT_US` 100):

1. `force_root_en` → `clk_prepare_enable(core_root_clk)` (gfx3d_clk_src);
2. `reset_aon` → assert then de-assert `GMEM_RESET` (bit 4) on
   `domain_addr` 0x05065130 (1 us each way); then clear `GMEM_CLAMP_IO`
   (bit 0) on `domain_addr`;
3. read GX GDSCR 0x05066094: if `HW_CONTROL` (bit1) set → `-EBUSY`
   (no write); else clear `SW_COLLAPSE` (bit0), `mb()`, `udelay(1)`, poll
   **base GDSCR bit31 `PWR_ON`** up to `gds_timeout` (100) × 1 us — timeout
   at 100 us (single pass, no `hw_ctrl_addr` retry);
4. on success two `udelay(1)`s, then `clk_disable_unprepare(core_root_clk)`;
   `toggle_mem=true` (no `qcom,retain-mem`) and `retain-periph` present →
   `toggle_periph=false` (peripheral retention untouched).

Disable is the reverse: root clock on → `HW_CONTROL` check → set
`SW_COLLAPSE` → since GX has no `qcom,no-status-check-on-disable`, it polls
base `PWR_ON` for 0 up to 100 us → set `GMEM_CLAMP_IO` → root clock off.

Normal KGSL owner order (`kgsl_pwrctrl.c`): `kgsl_pwrctrl_enable()` does
`pwrrail(ON)` (regulators in DT order: `vddcx` first then `vdd`, i.e.
`gdsc_gpu_cx` then `gdsc_gpu_gx`) → `kgsl_pwrctrl_clk(ON)` (clocks incl.
`gfx3d_clk_src`/`gpucc_gfx3d_clk`, `gpu_cfg_ahb`, `bimc_gfx`, ...) →
`kgsl_pwrctrl_axi(ON)`; disable is reversed.  In gdsc terms enabling GX
requires `GPUCC` register access (`GPU_CFG_AHB`), the `core_root_clk`
(gfx3d_clk_src) and the `vdd_gpucc`/CPR4 `gfx_corner` plus `vdd_mx` votes.

## 2. Observable vs unknown, and the first GX blocker

Observable read-only in A2b (GPUCC window, only while CX `hw_ctrl` bit31 = 1
and the transaction is on time, error-free, with ownership and gates
confirmed):

- `GX_GDSCR` 0x05066094: `SW_COLLAPSE` bit0, `HW_CONTROL` bit1,
  `SW_OVERRIDE` bit2, `PWR_ON` bit31 (same bit layout as CX);
- `GFX3D_CMD_RCGR` 0x05066070: root clock command/status (bit31 root status);
- `GFX3D_CBCR` 0x05066098: branch enable bit0 and halt nibble 31:28.

Unknown / not observable here: actual CPR4 `gfx_corner` voltage and
`vdd_gpucc`/`vdd_mx`/`vdd_gpu_mx` votes, RPM states, TZ/HYP votes on GX
GDSCR, whether `gfx3d_clk_src` parent PLL is up, GPU core liveness, SMMU/PAS,
firmware.  A CX `hw_ctrl` bit31 = 1 does **not** imply GX is powered.

Expected first blocker (to be confirmed by the A2b run): with no KGSL /
regulator owner in UniXNU, GX GDSCR reads like the CX baseline
(`SW_COLLAPSE=1`, `PWR_ON=0`) → **`gx-sw-collapsed`** ("no one has requested
GX; owner missing"); GFX3D branch is expected off (`GFX3D_CBCR` enable=0 /
nibble 8).  `gxFirstBlocker()` classifies the observed word as
`gx-sw-collapsed`, `gx-hw-control`, `gx-sw-override`, `gx-requested-no-feedback`,
`gx-pwr-on`, `gx-pwr-on-collapsed`, `gx-gdscr-invalid` or
`gx-read-not-performed`.  These are observations, **not a write permit**.

## 3. A2b probe transaction

Default off (`cb-gpu-a2b=1`), mutually exclusive with `w1`, `cb-gpu-a1`,
`cb-gpu-a2a`, `cb-gpu-a2a1`, `cb-gpu-a2a2`, `cb-gpu-a2a3`; same debug/serial/
sinks policy, board identity and pinned resource plan as A2a.3.

Write set is unchanged from A2a.3: GCC `0x00046040` bit0 <= 2 writes
(BIMC_GFX hold/release) and GPUCC/CX GDSCR `0x05066004` bit0 <= 2 writes
(`SW_COLLAPSE` request/withdraw).  No writes to GX/GFX3D/PLL/CPR/RPM/reset/
clamp.  Reuses the bounded `mach_absolute_time` `spinForUs` waits and the
A2a.3 admission/late-on/withdraw state machine.

GX read points (`readGxSample`: GDSCR 0x05066094, GFX3D_CMD_RCGR 0x05066070,
GFX3D_CBCR 0x05066098):

1. **pre** — before holding BIMC (only if `GPU_CFG_AHB` is on);
2. **on** — only after the CX request's `hw_ctrl` feedback shows bit31=1
   with `feedback_valid`, no error and no late-on, and before the CX
   withdraw; timeout/conflict skips the GX read and goes straight to rollback;
3. **post** — after the CX withdraw / BIMC release.

The probe logs `CB-GA2B stage=gx probed=... blocker=... evidence=...`
`pre[...] on[...] post[...]` plus the standard A2a.3 `summary`/`done`, and
keeps all hold-period logging deferred until after rollback.

## 4. Minimal next reversible experiment (proposal only, not armed)

After A2b confirms `gx-sw-collapsed` / `GFX3D off` and the gates are clean,
the smallest possible reversible next experiment would be a single GX GDSCR
`SW_COLLAPSE` clear (0→1→0) while CX is held, with the same admission gate
(gates on, `GX_GDSCR` fresh re-read shows `SW_COLLAPSE=1`, `HW_CONTROL=0`,
`SW_OVERRIDE=0`, `PWR_ON=0`), `gds.c`-faithful 100 us poll on base `PWR_ON`
(no `hw_ctrl_addr`), `core_root_clk` (gfx3d_clk_src) state observation, and
reverse-order withdrawal before releasing CX/BIMC.  It would require its own
review of owner (kgsl vdd regulator absent), CPR4 `gfx_corner` / `vdd_gpucc`
/ `vdd_mx` votes and TZ votes — none of which A2b can prove.  A2b does not
perform it and its read-only results are not a write permit.