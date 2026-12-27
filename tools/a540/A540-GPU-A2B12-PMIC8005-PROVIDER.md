# GPU-A2b.12: PM8005 S1 provider core and typed transaction safety

Status: offline callback-only provider core and host regression only. No kernel
image, device run, SPMI/MMIO/RPM operation, PMIC write, voltage/clock change,
Wi-Fi/Data change or GPU submission was performed. The review base is GPU
commit `cfae676e811c79ec00ed511c98a471d55597128d`.

## 1. Pinned QPNP COMMON2 behavior

The audit is pinned to LineageOS `9932c9e387c8e9a82f3ce57b2104216c3ae958bb`
and `drivers/regulator/qpnp-regulator.c`
(SHA-256 `a046f9bda937c5ff71171e107a5fb22601de7e2da7727d2b3a9d4e60cecdf3e7`).
The 13 exact line checks are recorded in
`evidence/20g81-a2b12-pmic8005-provider.json`.

Relevant facts:

- PM8005 S1 is QPNP FTS426 / FTSMPS2, subtype `0x0a`, with PPID `0x514` on
  SID 5 and the existing shared SPMI owner. The provider never discovers or
  opens the bus itself.
- COMMON2 set point is a little-endian millivolt pair at `0x40/0x41`. The
  driver writes both bytes as one two-byte operation; the MSB is written even
  when unchanged. `get_voltage()` reads `vreg->ctrl_reg`, a software shadow,
  not a measured rail voltage.
- Enable/disable is a masked write of bit 7 at `0x46`, preserving the low
  seven bits. The pinmux/other bits are not owned by this transaction.
- FTSMPS2 initialization requires reading `0x61` to compute slew delay. The
  pinned model uses the A2b.4 decoder (`4800 kHz`, `4 mV` step, delay
  `2 << code`, margin `10/11`). The provider therefore requires a successful
  step read before it can arm.
- The set point is required to be 4 mV aligned and inside the PVT1 board range
  `516000..1088000 uV`, and must not exceed the captured ULS. This provider
  does not silently round a target up.

## 2. Offline provider core

`CheeseburgerPmic8005ProviderCore.h` adds `Pm8005S1ProviderCore`, a
transaction-scoped provider with injected callbacks only. It does not map
MMIO, take `IOLockLock`, call `spmiWrite`, create an RPM packet, or modify the
existing `PmicButtons` object.

Admission is explicit:

```text
shared SPMI owner ready
shared lock and dedicated observer lane ready
unique PPID 0x514 / EE0 APID mapping verified
FTS426 type/subtype identity verified
external consumer state known
complete captured baseline (including step) valid and compatible
```

`capture()` reads only the A2b.4 whitelist through callbacks. `arm()` reruns
the A2b.4 decoder over that snapshot and refuses invalid voltage step, hardware
range, mode, ULS consistency, disabled/invalid step or board incompatibility.
The synthetic host baseline `752 mV` / ULS `1120 mV` is only a test vector;
`1120 mV` covers the `1088 mV` board maximum and is not a requested set point.

The modeled transaction sequence is:

```text
setEnabled(true)
  -> pre-read enable, compare to baseline snapshot
  -> masked bit7 write only if baseline is disabled
  -> readback exact byte
  -> wait 500 us enable time

setVoltage(target)
  -> validate 4 mV alignment, PVT1 range and ULS
  -> pre-read voltage pair, compare to expected baseline/target
  -> one two-byte 0x40/0x41 write
  -> readback exact LE mV pair
  -> wait ceil(|delta| / decoded slew rate)

setVoltage(baseline)
  -> only allowed while our target is held
  -> pre-read target, write baseline pair, readback and wait slew

setEnabled(false)
  -> only releases a bit7 set by this provider
  -> pre-read, clear bit7 preserving low bits, readback
```

The provider never writes mode `0x45`, ULS `0x68/0x69`, or step `0x61`.
A pre-existing enabled baseline is reported as no-change and can never be
disabled by this object. If an external change conflicts with the recorded
baseline/target, the operation returns `Conflict` and latches `faulted`.
Write `NotApplied`, `Unknown`, failed readback, or timing failure also latches
`faulted`, preventing a blind retry. `Unknown` preserves conservative
own-enable/own-voltage flags so a higher layer can retain the resource instead
of pretending it is restored.

## 3. Host replay/regression

`tests/macos/cheeseburger_pmic8005_provider_core.cpp` uses a fake PM8005 with
explicit register bytes and typed write outcomes. It verifies:

- whitelisted snapshot reads and zero PMIC writes;
- the synthetic full sequence:
  - enable byte `0x80`;
  - target `700 mV` written as `bc 02`;
  - restore `752 mV` written as `f0 02`;
  - disable byte `0x00`;
  - waits `500 us`, `6 us`, `6 us` for the synthetic 52 mV delta;
- pre-existing enabled baseline is not claimed or disabled;
- each binding fact independently blocks arm;
- invalid ULS/baseline and unaligned/out-of-range/above-ULS targets write
  nothing;
- concurrent enable/voltage changes return conflict;
- write reject/unknown, readback timeout and timing failure latch fault and
  retain conservative ownership;
- capture stops on the first failed read group;
- missing callbacks are rejected.

The test uses no hardware objects and does not prove a real PMIC transfer.

## 4. Integration gaps

The provider is intentionally not instantiated in
`NativeCheeseburgerInput.cpp`. The following still block real use:

1. `PmicButtons` currently exposes one-byte SPMI write, not the strict two-byte
   `0x40/0x41` write required by COMMON2. A future adapter must add and test
   that primitive behind the existing shared lock/lane; it must not open a
   second SPMI owner or interleave with the input driver.
2. `PowerLeaseProvider` in A2b.9 returns `bool`. The typed provider distinguishes
   `Success`, `NoChange`, `NotApplied`, `Unknown`, readback and timing failures.
   A2b.9 must be extended for those outcomes before wiring; collapsing
   `Unknown` into `false` is not sufficient.
3. There is no authorized calibrated PM8005 target. The `660 mV` value at
   257 MHz remains a model prediction, not a rail measurement or write target.
4. The actual CPR4 controller/calibration, mem-acc, root-clock and GDSC owners
   are still missing.

### Stop conditions

Stop on any missing binding fact, wrong PPID/identity, invalid baseline,
unaligned/incompatible target, external register change, write rejection or
unknown result, readback mismatch/timeout, timing failure, or any attempt to
clear an externally enabled baseline. Do not retry, widen the register set,
touch other PMIC blocks, open RPM/Wi-Fi/MPSS, or run a device experiment from
this offline state.
