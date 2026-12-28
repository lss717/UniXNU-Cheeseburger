# GPU-A2a.1: bounded GCC BIMC_GFX branch-clock experiment

Status: source, PVT1 DTB and pinned LineageOS 9932c9e3 audit for the OnePlus 5
MSM8998 / Adreno 540 target.  This document describes a single-register,
bounded, reversible branch-clock experiment.  It does not authorize device
access by itself; an on-device run needs a separate explicit instruction.
The main worktree, Wi-Fi, RPM, Q6 and existing CPU desktop stay untouched.

## 1. The only register in scope

| Item | Value |
| --- | --- |
| GCC node (PVT1 FDT #3) | `/soc/qcom,gcc@100000`, `compatible = "qcom,gcc-8998-v2"` |
| GCC window | `0x00100000 + 0x000b0000` (`reg-names = "cc_base"`) |
| GCC supplies (DT) | `vdd_dig-supply` phandle `0x58` (`pm8998_s1_level`), `vdd_dig_ao` `0x59` |
| Target clock | `gcc_bimc_gfx_clk` |
| Target register | `GCC_BIMC_GFX_CBCR` = **`GCC + 0x00046040`** |
| Other GPU GCC clocks (never written) | `GCC_GPU_CFG_AHB_CBCR` = `+0x71004`, `GCC_GPU_BIMC_GFX_CBCR` = `+0x71010` |

The offsets come from `include/dt-bindings/clock/msm-clocks-hwio-8998.h` at the
pinned commit: `GCC_BIMC_GFX_CBCR 0x46040`, `GCC_GPU_BIMC_GFX_CBCR 0x71010`,
`GCC_GPU_CFG_AHB_CBCR 0x71004`.  The PVT1 GCC node carries **no** `clocks` or
`clock-names` property; there is no software-modeled parent clock to vote.

## 2. LineageOS 9932c9e3 semantics for `gcc_bimc_gfx_clk`

`drivers/clk/msm/clock-gcc-8998.c`:

```c
static struct branch_clk gcc_bimc_gfx_clk = {
        .cbcr_reg = GCC_BIMC_GFX_CBCR,
        .has_sibling = 1,
        .check_enable_bit = true,
        .no_halt_check_on_disable = true,
        .base = &virt_base,
        .c = { .dbg_name = "gcc_bimc_gfx_clk",
               .ops = &clk_ops_branch, CLK_INIT(gcc_bimc_gfx_clk.c) },
};
```

- `struct branch_clk` in `include/soc/qcom/clock-local2.h` declares
  `const u32 halt_check`, `bool toggle_memory`, `bool no_halt_check_on_disable`,
  `bool check_enable_bit`.  This static initializer sets only the last two, so
  `halt_check == 0` (`#define HALT 0` in `include/linux/clk/msm-clk-provider.h`)
  and `toggle_memory == false`.  `aggr_sibling_rates` is also zero, so
  `branch_clk_prepare()` returns immediately without touching the parent.
- `drivers/clk/msm/clock-local2.c` `branch_clk_halt_check()` polls up to
  `HALT_CHECK_MAX_LOOPS = 500` times with `udelay(1)`; for `BRANCH_ON` it
  accepts the halt nibble `0x0` or `0x2`, for `BRANCH_OFF` it requires `0x8`.
- `branch_clk_enable()`: `toggle_memory` is false so no RETAIN bits are
  written; the function reads CBCR, ORs `CBCR_BRANCH_ENABLE_BIT` (bit 0) and
  writes it back; because `no_halt_check_on_disable` is true it adds
  `udelay(5)`; then it runs the 500-iteration `BRANCH_ON` halt poll.  On
  timeout it calls `branch_clk_disable()`.
- `branch_clk_disable()`: reads CBCR, clears **only bit 0**, writes it back;
  because `no_halt_check_on_disable` is true it does **not** poll halt status;
  `toggle_memory` is false so no RETAIN bit is cleared.
- `branch_clk_handoff()` treats bit 31 (branch off) or a clear bit 0 as
  `HANDOFF_DISABLED_CLK`, i.e. bit 0 is the software enable indicator.

This is exact Linux behavior for this clock; it is not a generic "any branch
clock" rule.

### Linux keeps it on; KGSL also uses it

`clock-gcc-8998.c` `msm_clock_gcc_probe()` keeps three clocks active:

- `clk_prepare_enable(&gcc_bimc_gfx_clk.c)` - "Keep bimc gfx clock port on all
  the time";
- `clk_prepare_enable(&gcc_gpu_cfg_ahb_clk.c)` - GPUCC register access clock;
- `clk_prepare_enable(&cxo_clk_src_ao.c)`;
- plus `clk_set_flags(&gcc_gpu_bimc_gfx_clk.c, CLKFLAG_RETAIN_MEM)` only.

In the PVT1 `kgsl-3d0` DT node, `gcc_bimc_gfx_clk` is the `mem_clk` entry
(clock index 3 of `core_clk, iface_clk, rbbmtimer_clk, mem_clk, mem_iface_clk,
isense_clk, rbcpr_clk, iref_clk`).  The `arm,smmu-kgsl@5040000` node also
lists `gcc_bimc_gfx_clk` among its clocks.  `kgsl_pwrctrl.c` enables clocks in
the `pwrrail -> clk -> axi` order (`kgsl_pwrctrl_enable()`: `pwrrail(ON)`,
then `kgsl_pwrctrl_clk(ON)`, then `kgsl_pwrctrl_axi(ON)`); on the disable side
the order is reversed.  So the Linux-only picture is: probe holds it on
permanently and KGSL/SMMU also reference it while the GPU is active.

UniXNU has no Linux clk framework, no KGSL, no SMMU driver and no GPU service
on this branch.  The measured A1/A2a baseline is:

```text
gcc_bimc_gfx   = 0x80000000   (bit 0 = 0, halt nibble 0x8 = off/halted)
gcc_gpu_bimc_gfx = 0x00000001 (on)
gcc_gpu_cfg_ahb  = 0x20008001 (on)
gpucc_cxo_cbcr   = 0x00000001 (on)
CX base          = 0x00222001  (SW_COLLAPSE=1, off-collapsed)
```

The branch is already off in this image, so enabling it for the experiment and
clearing our own bit returns to the measured baseline.  This is the opposite of
Linux, where the GCC probe's permanent enable must not be revoked; here nobody
holds it.

## 3. Ownership and single-writer audit (this GPU branch)

A full `git grep` over `E:\WindowsData\Project\ios16\UniXNU-gpu` shows:

- `gcc_bimc_gfx_clk` / `GCC_BIMC_GFX_CBCR` / `0x46040` are read only by the
  A1 and A2a diagnostics (`CheeseburgerGpuA1*`, `CheeseburgerGpuA2*`) and,
  after this change, read and written only by GPU-A2a.1.
- All other GCC writes in this branch target other registers:
  - `CheeseburgerQup.h`: `GCC_BLSP2_AHB_CBCR` `+0x52004`, BLSP2 QUP I2C
    `+0x26008` (and `CheeseburgerTouch.h`: BLSP1 `+0x17004`, QUP5 `+0x21008`);
  - `NativeCheeseburgerUsb.cpp`: `+0x12000`, `+0x6a000`, `+0xf000`;
  - `NativeCheeseburgerInput.cpp` w1 diagnostics are read-only or target
    `+0x79000`.
  None equals `+0x46040`.
- No code in this branch opens a second RPM transport, votes Q6/Wi-Fi, touches
  GPUCC/GDSC/GFX3D/CPR, or publishes a GPU service.

Residual limits, stated explicitly:

- TrustZone or another hardware master is not observable from the AP.
  However, the only software enable for this branch is CBCR bit 0, and the
  measured baseline has bit 0 clear and the halt nibble at `0x8` (off).
- A concurrent writer could theoretically set bit 0 while our ~500 us window
  is open.  The runtime gate requires the baseline to be off, the release
  value is recomputed from a fresh read (never from the baseline snapshot),
  and the code only ever touches bit 0; it does not touch other bits.

## 4. Bounded sequence implemented by GPU-A2a.1

`CheeseburgerGpuA2A1Core.h` is a pure host-testable state machine and
`CheeseburgerGpuA2A1.h` is the kernel adapter.  The adapter is default off and
requires **all** of:

- boot argument `cb-gpu-a2a1=1` (other values and absent = no action);
- absence of `w1` (any non-zero value), `cb-gpu-a1=1` and `cb-gpu-a2a=1`;
- `/chosen/unixnu-log` exact `debug=1`, `serial=1`, `sinks=2`;
- ADT root `unixnu,board-id = oneplus,cheeseburger` and compatible list
  containing `oneplus,cheeseburger` + `qcom,msm8998`;
- pinned resource plan (`GCC 0x00100000 + 0x000b0000`, offset `0x46040`).

Then, with one `OnceGate`, the state machine runs:

1. read baseline (1 read).  Only `bit0 == 0 && halt nibble == 0x8` (off) may
   proceed.  `bit0 == 1` -> `already-held`; `bit0 == 0 && nibble in {0,2}` ->
   `baseline-conflict-on`; anything else/sentinel -> `baseline-unknown`.  In
   those cases **no write** happens and `writes=0`.
2. write `enableWriteValue(baseline) = baseline | 1` (write #1, only bit 0).
3. wait 5 us (LineageOS `no_halt_check_on_disable` delay), then poll up to
   500 times, 1 us apart, for halt nibble `0` or `2`.  A timeout records
   `first_error=enable-timeout` and still falls through to release.
4. re-read the current value (1 read) and, if our bit is still set, write
   `releaseWriteValue(current) = current & ~1` (write #2, derived from the
   fresh read, never from the baseline snapshot).  If our bit was already
   cleared, no second write is issued.
5. poll (bounded to 500 x 1 us, observational only) until the halt nibble is
   `0x8`; results are `restored-off`, `released-still-on` (our bit released
   but hardware still running - a shared/external holder, not a failure of
   our write), `release-not-stuck` (bit 0 did not clear) or
   `uncertain-invalid` (sentinel/unknown).

Maximum writes: **2**.  Each write only touches bit 0.  No retry, no
escalation: every failure path ends with `first_error` recorded and a single
release attempt (or none if the baseline was not off).

## 5. Log contract (`CB-GA21`, serial/COM)

When enabled the adapter logs, in order: `stage=gate`, `stage=board`,
`stage=resource`, `stage=contract`, `stage=mmio`, `stage=baseline`,
`stage=enable-write`, one or more `stage=enable-poll`, `stage=release-read`,
`stage=release-write`, `stage=release-poll`, and a final `stage=done` line:

```text
CB-GA21 stage=done result=tested|observed|skip reason=... mmio_reads=N writes=0|1|2 recovery=... first_error=...
```

The `done` values expected in the normal case (if the hardware behaves like
the Linux driver):

- baseline `0x80000000`, enable write `0x80000001`, on-flavour poll value
  `0x00000001`/`0x20000001`, release write `0x00000000`/`0x00000001`,
  release poll `0x80000000`;
- `result=tested`, `recovery=restored-off`, `first_error=none`, `writes=2`;
- any baseline that is not off (bit 0 = 0 and halt nibble 0x8) is never
  written; the gate reports `writes=0 recovery=not-needed first_error=<reason>`.

If the poll sees `0x00000001` and never returns to `0x8` after the release
write, the log says `recovery=released-still-on` and `writes=2`; that means our
own request was removed, not that the GPU core or CX domain is powered.

## 6. What this experiment does and does not prove

It can prove, on a live run:

- the GCC window is accessible for write and the CBCR bit 0 can be set from
  the measured off baseline;
- the halt status nibble transitions off (`0x8`) -> on (`0x0`/`0x2`) within
  the 500 x 1 us budget (or the timeout value);
- clearing only our bit 0 returns the register to `0x80000000` (or reports
  `released-still-on`).

It does **not** prove: the parent clock frequency, VDD_DIG rail state, GPU CX
GDSC power-on, VDD_GPUCC/CPR corner, SMMU/PAS/ZAP ownership, that the GPU core
is alive, that the GPU can execute commands, or any Metal/pixel behavior.  It
is not an A2 power-on and must not be described as one.  VDD_DIG remains an
RPM-owned shared rail and A2a.1 never reads or writes RPM.

## 7. Stop conditions for an on-device run

Stop (the code itself does) on: wrong board, absent/non-exact debug log policy,
any active `w1`/A1/A2a probe, an inaccessible GCC window, a baseline that is
not off, a poll read of `0xffffffff` or an unknown nibble, an enable timeout,
a failed release read, or a release that does not clear bit 0.  Never retry,
never widen the scope to another register or to CX/GX/GDSC/GFX3D in the same
boot.