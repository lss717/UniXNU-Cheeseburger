# GPU-A2b.3: PM8005 S1 SPMI visibility and hardened shared-MX model

Status: offline implementation plus a default-off, single-shot diagnostic for
the next authorized boot.  It does not enable any regulator, change a voltage,
read CPR4 fuses, touch RPM, or program GFX3D/GX/CX.

## 1. Pinned board and source facts

The PVT1 FDT #3 has `/soc/qcom,spmi@800f000` with:

- `compatible = "qcom,spmi-pmic-arb"`
- `qcom,channel = <0>`, `qcom,ee = <0>`, `qcom,reserved-chan = <511>`
- `reg-names = "core", "chnls", "obsrvr", "intr", "cnfg"` at
  `0x0800f000`, `0x08400000`, `0x09400000`, `0x0a400000`, `0x0800a000`

`/soc/qcom,spmi@800f000/qcom,pm8005@5` has `reg = <5 0>`, and its child
`regulator@1400` is `compatible = "qcom,qpnp-regulator"`, `reg = <0x1400 0x100>`,
`regulator-name = "pm8005_s1"`, `qcom,enable-time = <500>`, voltage range
`516000..1088000` uV, and no `qcom,force-type`.

LineageOS `9932c9e3` `drivers/spmi/spmi-pmic-arb.c` computes the v2/v3 PPID as
`(sid << 8) | (addr >> 8)`, so the PVT1 identity is `sid=5`, `ppid=0x514`.
The APID is a runtime mapping-table value and must be discovered; it is never
assumed.  `spmi-pmic-arb.c:897-939` shows that the kernel lookup scans channel
records and returns a matching mapping, while the older UniXNU
`PmicButtons::findApid()` had a fallback to an APID owned by another EE.  A2b.3
does not call that fallback for authorization: it scans every APID itself,
requires exactly one non-reserved mapping for PPID `0x514`, rejects duplicates
and reserved APID 511, and requires the ownership field to name EE 0.  An
unexpected owner, high ownership bits, non-v3 arbiter, or malformed map stops
before any observer access.

The observer offsets are the v3/v2 arbiter rule from
`spmi-pmic-arb.c:1061-1073`: `0x1000 * ee + 0x8000 * apid`.  For EE 0 this is
`0x09400000 + 0x8000 * apid`; the code uses a local `IOMemoryMap` and local
`SpmiLane`, not any key/battery/torch slot.  The existing `PmicButtons` core
and configuration mappings and `lock_` are used for the mapping snapshot.
The map scan only reads `readMmio()`; the lock is released before the observer
read calls `PmicButtons::spmiReadAt()`, which takes the same lock internally.
There is no recursive locked read.

## 2. Optional identity read and side-effect boundary

`drivers/regulator/qpnp-regulator.c` defines
`QPNP_COMMON_REG_TYPE = 0x04` and `QPNP_COMMON_REG_SUBTYPE = 0x05`; its
`qpnp_regulator_match()` reads the 0x01..0x05 version block during probe.
The PVT1 node has no `qcom,force-type`, so the hardware TYPE/SUBTYPE byte read
is meaningful as an identification observation.

Only after the board, arbiter v3, exact mapping, and EE-owner checks pass does
A2b.3 issue one TYPE read (`0x04`) and, if it succeeds, one SUBTYPE read
(`0x05`).  Each read is an `EXT_READL` to the observer window.  The arbiter
requires an MMIO command write at `obsrvr + 0x00` and status/data reads; these
are reported as `obswr` and are not PMIC peripheral writes.  The probe has no
`spmiWriteAtRaw`, `spmiWriteAtLocked`, `writeRegister`, `rwChannel_` or PMIC
voltage/enable path.  `pmicwr=0` is a code-level invariant for this diagnostic.
A timeout poisons only the local lane, stops the sequence, and does not retry.

The probe records `arb`, `feat`, `sid`, `ppid`, `matches`, `apid`, `own`,
`map`, `raw`, TYPE/SUBTYPE bytes, and `obswr/pmicwr`.  It does not derive or
write a voltage from TYPE/SUBTYPE.

## 3. Admission and stopping conditions

`CheeseburgerGpuA2B3.h` is called only from the key-input instance after
`pmic_.init()` succeeds.  It is default off and requires both
`cb-gpu-a2b3=1` and the exact debug policy (`debug=1`, `sinks=2`, `serial=1`).
It is mutually exclusive with `w1` (`w1 != 0`), `cb-gpu-a1`,
`cb-gpu-a2a`, `cb-gpu-a2a1`, `cb-gpu-a2a2`, `cb-gpu-a2a3`, and
`cb-gpu-a2b`.  While `cb-gpu-a2b3=1` is selected, the earlier GPU probe calls
at `native_cheeseburger_input_start` are suppressed so they cannot run before
the PMIC manager exists.

The diagnostic stops without escalation on:

- wrong board identity, wrong arbiter major, failed debug/log policy;
- PMIC maps unavailable or duplicate/reserved/invalid APID mapping;
- owner not EE 0 or malformed owner field;
- observer map failure, read timeout, or incomplete TYPE/SUBTYPE read;
- any conflicting GPU/Wi-Fi probe argument.

Failure never changes input initialization, key/battery/torch state, or boot
success.  A successful map and identity read is still not a regulator provider
and is not permission to write PM8005 S1 or any GPU/KGSL resource.

## 4. Shared MX hardening (A2b.2 follow-up)

`CheeseburgerRpmMxCore.h` now validates `vlvl` to `16..384` and `swen` to
`0..1` in request construction and demands.  Baselines carry explicit
provenance: `OwnerBoot` and `OwnerReconciled` are authoritative;
`HistoricalAck`, `SoftwareCache` and `VoltageReadback` are rejected.  An
invalid or non-authoritative observation invalidates the cell rather than
reusing an old value as a withdrawal target.

A transaction preflights all keys/sets carrying local intent.  If any needs
work but has unknown baseline/current state, no key in that transaction is
submitted; the manager no longer skips one unknown key and writes a sibling.
The model distinguishes `no-request`, known/no-change, known/needs-write,
unknown-baseline and unknown-current.

`RpmSingleReaderChannel::claim()` is only an object-local exclusion proof; it
does not prove global RPM ownership.  The production integration must use the
already-existing sole global owner and its one reader.  The current GPU branch
does not instantiate a real transport, does not send RPM requests, and keeps
the shared baseline unknown until a real owner provides authoritative boot or
reconciled state.  `rpm_vreg_get_voltage()` returns `reg->req.param` software
cache, a historical ACK does not identify this boot's AP request, and a
voltage readback is not a level baseline.

## 5. Test and image acceptance

Host tests cover exact PPID/address derivation, default-off/conflict gates,
wrong board, non-EE0, duplicate/reserved/invalid APID, missing map, owner
validation, TYPE/SUBTYPE success/timeout paths, observer-write versus PMIC-write
separation, and zero peripheral writes.  MX tests additionally cover invalid
value rejection, baseline provenance, no partial multi-key submission, and
unknown after timeout without retry.

The next authorized on-device acceptance is limited to observing the
`CB-GA2B3` map/ownership result and, only after an exact EE0 mapping, the
single TYPE/SUBTYPE read.  Any `reason=...` stop is a successful negative
observation; never retry on the device or widen the probe to enable/voltage
writes.  A full PM8005 provider and CPR4 calibration remain separate work.
