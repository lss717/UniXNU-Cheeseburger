# GPU-A2a.3: single reversible CX request behind a held BIMC_GFX clock

Status: offline implementation and host-tested state machine for the OnePlus 5
MSM8998 / Adreno 540 target.  Default off (`cb-gpu-a2a3=1`), log tag `CB-GA23`.
This document does not authorize device access by itself.  Semantics are taken from
LineageOS `9932c9e3` `drivers/clk/msm/gdsc.c` (`gdsc_enable`/`gdsc_disable`,
`poll_gdsc_status`, `TIMEOUT_US`) and `clock-gpu-8998.c`, plus PVT1 FDT #3
(`gdsc_gpu_cx` 0x05066004 + hw_ctrl 0x05066008, `qcom,no-status-check-on-disable`).

## 1. What is allowed to be written

| Target | Write? | Limit |
| --- | --- | --- |
| GCC `0x00046040` (`gcc_bimc_gfx_clk` CBCR) bit 0 | yes | <= 2 (hold, release) |
| GPUCC/CX GDSCR `0x05066004` bit 0 (`SW_COLLAPSE`) | yes | <= 2 (request clear, withdraw set) |
| CX `hw_ctrl 0x05066008` bit 31 | read-only | - |
| GPUCC `CXO_CBCR 0x1020`, GCC `0x71004` / `0x71010` | read-only | - |
| GX, PLL, CPR, RPM, KGSL, Q6, SMMU, PAS, firmware | never | - |

All other GDSCR bits (including `PWR_ON` bit31) are preserved: the only
modified bit is `SW_COLLAPSE` bit 0.  Writes are bounded: BIMC 2 and CX 2.

## 2. Fixes over A2a.2 that gate this experiment

1. **Deadline first, state second.**  The real A2a.2 sample showed
   `enable-poll ... elapsed_us=20329` while the deadline is 2000 us; because
   the old loop broke on ON before checking time, it was reported as success.
   Now any ON observed after the deadline is `late-on` (`enable-late-on` /
   `cx-late-on`): the real state value is preserved, but no escalation is
   allowed and the only next step is the safe withdrawal path.  A first hold
   that is late prints the blocker, withdraws our clock bit and issues **zero**
   CX writes.
2. **Split live admission from post-release acceptance.**  `cxReqBegin()` no
   longer reuses `evaluateCxPrereq()` (which requires `recovery=restored-off`
   and therefore conflicts with requesting CX while still holding the clock).
   `evaluateCxWriteAdmission()` is the live gate: our own clock held, enable
   on-time, no transaction error, `GPU_CFG_AHB` + `GPU_BIMC_GFX` + `CXO` all
   on, CX off-collapsed before/during, no `HW_CONTROL`/`SW_OVERRIDE`/
   `PWR_ON`, `hw_ctrl` bit31 clear.  Before the CX write the two CX registers
   are re-read and must equal the admitted snapshot
   (`cx-concurrent-change-before-write` otherwise).
3. **Withdrawal ownership is explicit.**  `CxWithdrawState` distinguishes
   `not-requested`, `withdrawn-confirmed` and `withdraw-uncertain`.
   `cxReqWithdrawWritten()` no longer clears `own_request`; only the settle
   read with `SW_COLLAPSE=1` (and no control conflict) is
   `withdrawn-confirmed`.  `HW_CONTROL`/`SW_OVERRIDE`/control-bit changes,
   sentinels, `withdraw-not-stuck` and unsettled states are `withdraw-uncertain`
   and `retainedResources()` reports `cx-domain,bimc-gfx`: the CX request may
   still be asserted and our BIMC_GFX bit is retained (never force-closed and
   never escalated).  `cxReqClockReleaseAllowed()` is true only for
   `not-requested` or `withdrawn-confirmed`.

Timing record: the hold reference is taken **just before the BIMC enable
write** (not after an IOLog); the adapter records delay start/end and the
first MMIO return time in microseconds with `mach_absolute_time()` +
`absolutetime_to_nanoseconds()`.  No IOLog is emitted while the clock is
held: every hold-related log line and the fixed-size `Summary` are printed
only after the hold has been released (or explicitly retained).

### Bounded short spins instead of IODelay

The A2a.3 run measured `delay_start_us=0`, `delay_end_us=20086`,
`first_read_us=20088`, `elapsed_us=20089`: the ~20 ms was spent inside the
5 us `IODelay(5)` (preemptible `IOLib`/`clock` path, not hardware latency).
A2a.3 therefore never calls `IODelay()`/`IOPause()`; it uses a small
bounded spin (`spinForUs`) over `mach_absolute_time()` differences with
`absolutetime_to_nanoseconds()` conversion, keeping interrupts and
preemption enabled.  Budgets: 5 us pre-delay (`kSpinMaxItersPreDelay`),
1 us poll gaps (`kSpinMaxItersShort`), 100 us CX withdraw settle
(`kSpinMaxItersSettle`, phase limit 1000 us).  A spin that never advances
(`timer-frozen`), is preempted past the phase limit (`spin-overshoot` /
`cx-spin-overshoot` / `cx-settle-overshoot`) or ends short
(`cx-settle-wait-short`) takes the safe path: no CX escalation, and a
short settle can never be `withdrawn-confirmed`.  The 2000 us deadline
is unchanged.

Before the CX write the adapter re-checks the *current* hold elapsed
(`elapsedUs(t_hold) > 2000` -> `hold-late-before-cx-write`) and re-reads
BIMC_GFX (`hold-lost-before-cx-write`) plus both CX registers; it never
relies on the old enable-poll value.  CX feedback timing and BIMC release
timing both start **before** their write (`t_cx`, `t_rel`).  A late release
still distinguishes the observed state (`restored-off` with
`release_late=1`) from a deadline timeout.  The short `CB-GA23 stage=result`
line prints the real `blocker`, `cx_first_error`, raw `hw_ctrl`, phase
durations (`hold_us`, `enable_us`, `cx_fb_us`, `cx_settle_us`,
`release_us`, `total_us`), `bimc_writes`, `cx_writes`, `withdraw`,
`retained`, `late_on` and `release_late`.

## 3. Execution order (same transaction)

1. before sample (GCC + gated GPUCC/CX), baseline must be `0x80000000`
   (off); otherwise no write.
2. re-read BIMC; enable write `baseline | 1` (write #1); bounded poll with
   the 2000 us deadline; ON after deadline -> `enable-late-on` -> skip CX.
3. during sample; `evaluateCxWriteAdmission()`.
4. re-read CX GDSCR + hw_ctrl; must match the admitted snapshot.
5. `cxReqBegin()` -> write `gdscr & ~1` (CX write #1, request).
6. hw_ctrl feedback poll (500 polls / 2000 us, deadline first): ON -> continue;
   timeout or late-on -> withdraw; sentinel -> withdraw.
7. re-read GDSCR with control-bit checks; `HW_CONTROL` / `SW_OVERRIDE` /
   changed control bits -> `withdraw-uncertain` (no write, retained).
8. write `gdscr | 1` (CX write #2, withdraw); wait the
   `no-status-check-on-disable` **100 us** (`TIMEOUT_US`); read GDSCR +
   hw_ctrl: `SW_COLLAPSE=1` -> `withdrawn-confirmed`, hw_ctrl bit31 clear ->
   `restored-off`, bit31 set -> `released-still-on` (request withdrawn, but a
   TZ/HYP or other vote may still power the domain).
9. only if `cxReqClockReleaseAllowed()`: release BIMC (fresh read, clear own
   bit0 — BIMC write #2, bounded poll).  Otherwise retain `cx-domain,bimc-gfx`.
10. after sample; print the deferred stage lines, `stage=summary` and
    `stage=done` with write counts, `retained`, `withdraw_state`, first error
    and elapsed_us.

## 4. Tests

Windows host regression `tests/macos/cheeseburger_gpu_a2a3_core.cpp` simulates
the full adapter order and checks actual write counts on: the happy path
(BIMC 2 / CX 2, order hold -> cx request -> cx withdraw -> clock release);
the real **20329 us** enable sample (`enable-late-on`, CX writes 0, hold
released); boundary 2000 us (accepted) vs 2001 us (late); feedback deadline
boundary and `cx-late-on`; `HW_CONTROL` and `SW_OVERRIDE` races at the withdraw
read; `withdraw-not-stuck`; sentinel feedback/withdraw/settle; concurrent
change before the CX write; rejected live admission.  The A2a.2 host test also
covers the fixed late-on and withdraw-state semantics.