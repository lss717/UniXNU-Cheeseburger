# R2.75 isolated UEFI debug calibration prototype

This directory is an offline/review-only prototype for the R2.75 question:
whether the A-main UEFI environment can perform a bounded, reversible
execution-breakpoint and RAM-write-watchpoint calibration on its own test
functions.

It is not a boot image and it has not run on hardware.

## Files

- `rpm_debug_calibration_core.h`: host-testable state machine and record.
  No architectural access is performed by this header.
- `rpm_debug_calibration.h`: isolated AArch64 adapter using direct EL1 debug
  register access, DAIF masking and the existing DxeCore synchronous exception
  hook. Compile-time default is disabled (`RPM_DEBUG_CALIBRATION_ENABLE 0`).
- `patch_debug_calibration.py`: copies the two headers into a disposable EDK2
  tree and inserts the call after `InitializeCpuExceptionHandlers`.
- `run_isolated_build.sh`: isolated Mac build wrapper (requires the verified
  LLVM tool directory used for the R2.72 build).
- `../uefi-rpm-r275-debug-calibration-audit-20270102.json`: generated report.

## Safety invariants

- Wrong execution level, debug architecture, no breakpoint/watchpoint slots,
  debug authentication disabled, OS lock set, an already-enabled debug slot,
  an active MDSCR debug bit, or an existing synchronous handler all stop before
  any breakpoint/watchpoint write.
- Asynchronous exceptions are masked for the bounded calibration window and
  restored with a readback check.
- The calibration only reads/writes architectural debug registers, its own
  static record/runtime, one aligned normal-RAM slot, and the two self-authored
  probe functions. It never accesses RPM/FIFO/SCM/MMIO or any vendor PE.
- Expected breakpoint (`EC=0x31`, ELR equals the probe entry) and watchpoint
  (`EC=0x35`, WnR=1, FAR inside the aligned slot) events clear their own
  control bit before return.
- No hit is `UNKNOWN`, not success. All implemented breakpoint/watchpoint
  controls, MDSCR, DAIF, and OSLSR are checked/restored; mismatch produces a
  distinct failure result.

## Reproduce on the isolated Mac tree

```sh
python3 patch_debug_calibration.py <edk2-msm8998-root> --enable
bash run_isolated_build.sh <edk2-msm8998-root> <build.log>
python3 ../../../scripts/cheeseburger_rpm_r275_audit.py
```

R2.75 does not package a boot image and does not operate the phone.
