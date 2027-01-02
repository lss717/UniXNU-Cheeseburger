# R2.79 isolated DAIF correction model (not packaged in the R2.79 test image)

This directory is an offline-only fork of the R2.76 calibration core used to
audit and model the `PSTATE.D` masking error. It is deliberately **not** built
into the R2.79 single-variable test image; that image reuses the original R2.78
enabled FD and original control payload byte-for-byte.

## Finding

R2.76/R2.78 mask `DAIF` with `DaifBefore | 0x3c0` before arming the breakpoint
and watchpoint. Bits `0x3c0` include `PSTATE.D` (`0x200`), which masks
synchronous debug exceptions. The R2.78 record shows `DaifBefore=0x100`,
`DaifAfter=0x100`, and zero probe hits; the final enabled-samepath DxeCore
disassembly contains the corresponding `orr x8, x25, #0x3c0; msr DAIF, x8`.

## Safe correction

`rpm_debug_calibration_core.h` in this directory:

- refuses to run when the caller already has `PSTATE.D=1` (failure 16,
  `RPM_DEBUG_FAIL_DAIF_DEBUG_MASKED`) before any debug-register or handler write;
- masks only `FIQ/IRQ/SError` (`0x1c0`) during the bounded window;
- keeps `PSTATE.D` clear so the self-authored debug events can be delivered;
- restores the exact original `DAIF` before returning.

It does not change debug authentication, OS lock, EL2, or any platform control.
No UEFI image is built here; this is a host-verified correction for a later
reviewed package.

## Verification

```sh
python tests/build/test_cheeseburger_rpm_r279_daif.py -v
```

The test compiles the same DAIF-aware host fixture against legacy R2.76 and the
corrected R2.79 model. Legacy with `PSTATE.D` set suppresses both probes; R2.79
with `PSTATE.D` clear observes both probes while masking only A/I/F and restores
a non-zero disabled BCR/WCR baseline. An inherited `PSTATE.D=1` is refused with
zero debug writes.
