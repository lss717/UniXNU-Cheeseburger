# GPU-A2b.16: PM8005 S1 interface correction and external-consumer audit

Status: offline implementation and audit only. No image was built or run, no
PMIC/SPMI/RPM write, voltage change, fuse read, GX power action, Wi-Fi action or
production write path was added. Review base: `f6e3e8dd`.

## 1. The S1 hardware dependency versus the current implementation gate

The two existing layers answer different questions:

- `CheeseburgerGpuA2B15Core.h` models PM8005 S1 non-RPM pre-write evidence (local
  ownership/identity, capture, baseline, fresh reread, external consumer state,
  actual-rail evidence and write-path readiness). Its `s1_blocker_mask` does not
  include the RPM owner; RPM ownership is added only for the GX decision.
- `CheeseburgerPmic8005SpmiWriteCore.h` is the current SPMI emit contract. Its
  `assessPm8005SpmiGate()` explicitly adds
  `RpmOwnerBlocked` (`rpm-owner-or-w1-conflict`) whenever the shared RPM owner
  evidence is incomplete or W1 touched the raw rings.

`CheeseburgerGpuA2B16Core.h` composes both layers over the same input. It now
reports both facts without deleting the bottom interlock:

- `s1_hardware_requires_rpm_owner = false`: PM8005 S1 is an SPMI
  `qcom,qpnp-regulator` resource; the pinned LineageOS `qpnp-regulator.c` path
  does not call RPM to enable, disable or set its COMMON2 voltage.
- `s1_current_impl_requires_rpm_owner = true`: the current A2b.13 emit gate still
  requires complete single-transport RPM ownership and W1 exclusion.

The host regression covers the apparent contradiction directly. With every
A2b.15 local S1 precondition satisfied but no RPM owner evidence:

| Layer | Result |
| --- | --- |
| A2b.15 S1 pre-write decision | `s1_preconditions_met=true` |
| A2b.16 combined view | hardware has no RPM dependency; current implementation does |
| A2b.13 bottom gate | `Blocked/RpmOwnerBlocked`, first blocker `rpm-owner-or-w1-conflict` |
| Injected emit attempt | zero callbacks, zero lane generation, `authorizes_write=false` |

When all gates are deliberately supplied in the host fixture, the unchanged
A2b.13 encoder emits exactly one `EXT_WRITEL` (`0x401`) at SID 5 / PPID `0x514`,
offset `0x40`, length 2, mapped APID 1. That is an injected test callback route
only; no production callback is wired into `NativeCheeseburgerInput.cpp` and the
combined decision still reports `authorizes_write=false` and
`runtime_write_permit=false`.

The actual A2b.14 evidence remains blocked earlier, at
`external-consumer-state-unknown` (with fresh reread, actual rail and write-path
evidence also absent). W1 selected/touched, owner change, baseline drift,
external-consumer unknown, reread-timeout and missing transaction lock/lane all
produce zero callback and zero lane generation in the new host test.

## 2. PVT1 electrical consumer chain

`tools/a540/board_inventory.py` now has a semantic reverse lookup that inspects
only non-empty properties ending in `-supply`; it does not scan arbitrary binary
words for a phandle. It also rejects multi-cell supply properties and ignores
empty optional `*-supply` placeholders.

On the pinned PVT1 FDT #3 (DTB SHA-256
`29a50c3ecf2edc92e3108d8fbf33f184779766d87b0796768729c39f532255e1`):

1. `pm8005_s1` (`phandle 0xd0`) has exactly one direct supply consumer:
   `/soc/cpr4-ctrl@5061000` via `vdd-supply`.
2. The CPR4 controller's output regulator is
   `/soc/cpr4-ctrl@5061000/thread@0/regulator` (`gfx_corner`, phandle `0x2c`).
   This controller-to-child-output bridge is recorded separately; it is not
   pretended to be a `*-supply` phandle match.
3. `gfx_corner` has three direct supply consumers:
   - `/soc/qcom,gdsc@5066094` (`parent-supply`, `gdsc_gpu_gx`);
   - `/soc/qcom,gfxcc@5065000` (`vdd_gpucc-supply`);
   - `/soc/qcom,msm-thermal` (`vdd-gfx-supply`).
4. `gdsc_gpu_gx` (`phandle 0x1b3`) is consumed by
   `/soc/qcom,kgsl-3d0@5000000` through `vdd-supply`.
5. `/soc/regulator@1fcf004` (`phandle 0xd1`, `gfx_mem_acc_corner`) is a separate
   `mem-acc-supply` input to CPR4, not a PM8005 S1 consumer.

Thus the static possible chain is:

```text
PM8005 S1 -> CPR4 vdd -> gfx_corner -> {gdsc_gpu_gx, gfxcc, msm-thermal}
                                       gdsc_gpu_gx -> kgsl
```

The new evidence file is
[evidence/20g81-a2b16-external-consumer.json](evidence/20g81-a2b16-external-consumer.json).

## 3. Linux/Android, UEFI and current XNU are not interchangeable

### Historical Linux/Android reference

Pinned LineageOS `9932c9e3` source confirms the static consumers:

- `qpnp-regulator.c`: FTSMPS426 ops use COMMON2 0x40/0x41 set and `get_voltage`;
- `cpr3-regulator.c`: enables `ctrl->vdd_regulator` before updating CPR state and
  disables it in the reverse path;
- `clock-gpu-8998.c`: obtains `vdd_gpucc` and calls `regulator_enable/disable`;
- `gdsc.c`: maps `parent-supply` to `gdsc_gpu_gx`;
- `msm_thermal.c`: obtains `vdd-gfx` and calls `regulator_set_voltage`.

The historical Android ramoops dmesg (SHA-256
`e9a1651fef88ce220d297c07c2b674149305ddb79469ba2041511c14396681c1`) shows
CPR4 `gfx_corner` configuration/model output, GFXCC registration and
`gdsc_gpu_gx: supplied by gfx_corner`. It also shows
`msm_thermal ... Defer regulator vdd-gfx probe`; the excerpt does not prove a
later successful bind. These are historical Android facts, not current XNU
runtime observations and not a rail measurement.

### Current XNU tree

- `NativeCheeseburgerInput.cpp` has one `PmicButtons pmic_` instance and calls
  `pmic_.init(...)` before the default-off `runGpuA2B14Once(pmic_)` read probe.
- `PmicButtons::lock_` is a per-instance `IOLock`. It serializes that object's
  SPMI helper calls; it is not a global SPMI/RPM ownership ticket.
- `CheeseburgerGpuA2B14.h` sets all provider write callbacks to null and issues
  observer-channel read commands only. Its seven observer command writes are
  SPMI controller channel MMIO command writes, not PMIC peripheral writes.
- No runtime CPR4, GFXCC, GDSC, msm-thermal or KGSL supply consumer is present
  in `drivers/` or `package/` outside offline `*Core.h` models in this tree.
- `CheeseburgerPmic8005SpmiWriteCore.h` is not included by
  `NativeCheeseburgerInput.cpp`; there is no production PM8005 write callback.

This establishes what the current source tree does and does not contain. It
does not prove the absence of bootloader, secure-world or external consumers.

### UEFI and firmware handoff

The current UniXNU UEFI source only requests the NPA touch resource
`"/pmic/client/touch_screen"` through `ScalarRequest`; no PM8005, CPR4, GFXCC,
GDSC, SPMI or GPU-supply consumer was found in `package/`. The vendor UEFI image
(`MSM8998PKG_UEFI-al.fd`, SHA-256
`0e2a5d3e3a1fd402b37dccb84e6e7bce3d9a15ff426c139b39cfddc3b0220f86`) has no
available source in the workspace. An ASCII marker scan found none of the
searched rail strings, but that is not proof because firmware may be compressed
or use other data paths. Therefore the firmware/secure-world handoff remains
**unknown**.

## 4. Actual rail observability and next action

No independent actual-rail or power-good measurement source was found:

- A2b.14 read COMMON2 setpoint `752 mV`, mode `0x06`, enable bit `0x00`, ULS
  `1120 mV` and step `0x81`; these are configuration/setpoint values.
- Lineage `qpnp_regulator_common2_get_voltage()` returns
  `ctrl_reg[MSB/LSB] * 1000`, i.e. the cached setpoint, not an ADC or PGOOD.
- Lineage `cpr3_regulator_get_voltage()` returns a corner selector. The
  `regulator_get_voltage(ctrl->vdd_regulator)` in CPR3 init resolves through the
  PMIC cache on this path; the source comment saying "from hardware" must not be
  promoted to a rail measurement.
- The current XNU tree has no PM8005 S1 ADC/status/PGOOD channel. Existing
  PMIC/RRADC helpers are for other peripherals (for example USBIN), not S1.
- Historical Android dmesg reports modeled open-loop/closed-loop values, not an
  independent S1 rail reading.

Consequently A2b.16 finds **no new observable information** that would justify
another snapshot image. The correct next evidence is one of:

1. a calibrated board-level measurement of the S1 / `gfx_corner` rail under a
   separately authorized controlled boot;
2. vendor-supported PMIC or secure-firmware telemetry that exposes actual rail
   or power-good state without adding a second SPMI reader; or
3. an explicit bootloader/TrustZone handoff/ownership statement for the S1,
   CPR4 and GPU supply domains.

Until one exists, `external-consumer-state-unknown`,
`actual-rail-state-unknown`, `firmware-handoff-unknown` and the current
`rpm-owner-or-w1-conflict` implementation interlock remain blockers. This round
does not authorize a write, voltage change, GX enable or another on-device run.
