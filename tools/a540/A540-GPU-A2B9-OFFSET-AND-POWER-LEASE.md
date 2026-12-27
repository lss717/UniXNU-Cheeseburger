# GPU-A2b.9: CPR4 offset sensitivity and GX supply-lease state machine

Status: offline implementation and evidence only. No new kernel image, device
run, voltage/clock write, SPMI transaction, RPM queue operation, Wi-Fi/Data
change, SMMU/PAS/firmware access or GPU submission was performed. The A2b.7
zero-offset observation remains blocked and is not promoted to a CPR4 model
input or a hardware permit.

## 1. Offset fields: pinned source facts

The audit is pinned to LineageOS `9932c9e387c8e9a82f3ce57b2104216c3ae958bb`
and PVT1 FDT #3. The source hashes and 51 exact line checks are recorded in
`evidence/20g81-a2b9-offset-experiment.json` and checked by
`a2b9_offset_experiment.py --lineage-root ...`.

The four 4-bit fields are read from PVT1 row 65 bits 56:59, 52:55, 48:51 and
44:47. In `cpr3-mmss-regulator.c` they are decoded with a `10 mV` step and
passed as `volt_offset` to `cpr3_adjust_target_quotients()` (lines 479-493).
The relevant consequences are:

| Question | Result from pinned source | Consequence for PVT1 |
|---|---|---|
| Do offsets change open-loop voltage? | **No.** Open-loop values come from `init_voltage` (`cpr3-mmss-regulator.c:556-576`) plus the DT `qcom,cpr-open-loop-voltage-fuse-adjustment` (`cpr3-util.c:1436-1473`); the offset array is not an input there. | The observed `586/668/802/964 mV` generator points and the eight `648/660/668/724/804/872/932/964 mV` model levels do not change when offset values are varied. |
| Do offsets change target quotients? | **Yes.** `cpr3_apply_closed_loop_offset_voltages()` maps GFX corners 5..8 to fuse corners 1..4 (`cpr3-util.c:2160-2206`), and `_cpr3_adjust_target_quotients()` adds `cpr3_quot_adjustment(ro_scale, offset)` to every nonzero target quotient (`cpr3-util.c:2290-2318`). When any mapped adjustment is positive, increasing monotonicity is selected; otherwise decreasing monotonicity is selected (`cpr3-util.c:2401-2406`). | Offset values only affect target quotients on mapped upper GFX corners, plus any monotonicity clamps they trigger. They do not change the lower corners' direct entries, because the map entries for corners 1..4 are zero. |
| Do offsets enable/disable closed loop? | **No.** `cpr_allowed_hw` is cleared only by fuse `limitation` (`cpr3-mmss-regulator.c:873-879`); `cpr_allowed_sw` comes from the PVT1 `qcom,cpr-enable` boolean (`cpr3-util.c:1161-1162`); mode selection is in `cpr3-regulator.c:1584-1597`. | With PVT1 `limitation=0` and `qcom,cpr-enable` present, the Linux driver prints `Default CPR mode = closed-loop`. The 20G81 Android dmesg confirms that string. `qcom,cpr-hw-closed-loop` is absent in PVT1; the MMSS probe does not set `supports_hw_closed_loop`, so this is not the `HW closed-loop` branch. Actual bootloader/TrustZone/XNU CPR4 register mode remains unobserved. |
| Is aging active? | **No.** PVT1 `qcom,allow-aging-voltage-adjustment = <0>` (`cpr3-util.c:807-812` and the DTB parser). | `aging_covered=true` means the disabled policy is accounted for; it is not a claim that aging was measured or that its fuse was observed. No aging voltage adjustment is applied. |

The DTB also has `qcom,allow-aging-open-loop-voltage-adjustment = <1>` and
aging reference corner 8 / reference voltage `1088000 uV`; these are policy
data only because voltage adjustment is disabled.

## 2. Independent A2b.7 offset experiment

`a2b9_offset_experiment.py` reads the real A2b.7 compact evidence through the
existing `cpr4_com_bridge`. The bridge remains `blocked` with
`model_input=null`; the experiment is explicitly marked `experimental_only`,
`authorization_effect=none`, `hardware_access=false`, `write_permit=false`.
Its output is not consumed by `cpr4_fuse_capture.py` or any dispatch/authority
path.

Four scenarios were compared:

- `missing_offset`: offset presence is false, so the four fields are never
  defaulted to zero; target quotient coverage is `open-loop-voltage-only`;
- `observed_zero`: the A2b.7 four raw fields are all `0x0`, decoded to
  `[0,0,0,0] uV`; target quotient coverage is claimed only for this
  experiment;
- `perturb_plus`: synthetic raw `[1,0,0,0]` (+10 mV at the fused-map corner
  1, which maps to GFX corner 5);
- `perturb_negative`: synthetic raw `[0,0,0,15]` (-70 mV at fused-map corner
  4, which maps to GFX corner 8).

The independently reproduced Android check points are:

```text
fuse-corner open-loop: 586000, 668000, 802000, 964000 uV
Android OPP: 180 MHz = 648000 uV, 710 MHz = 964000 uV
model open-loop (8 levels): 648000, 660000, 668000, 724000, 804000, 872000, 932000, 964000 uV
initial 257 MHz corner 2 prediction: 660000 uV (model only)
```

No scenario changed any open-loop, floor, ceiling or mem-acc value. The
differences are confined to target-quotient coverage and, for nonzero
perturbations, upper-corner target quotients:

| scenario | monotonic selection | target quotient effect vs observed zero |
|---|---|---|
| `missing_offset` | not applied | every table value equals observed zero, but `target_quotients_covered=false` |
| `observed_zero` | decreasing | no value delta; covered=true under the experiment's assumption |
| `perturb_plus` | increasing | GFX corner 5 only: RO4 +23, RO5 +25, RO10 +21, RO12 +22, RO13 +18 |
| `perturb_negative` | decreasing | GFX corner 7: RO10 -15, RO12 -29, RO13 -52; GFX corner 8: RO10 -151, RO12 -154, RO13 -129 |

The exact per-level dense tables and deltas are in
`evidence/20g81-a2b9-offset-experiment.json`.

`row 65` contains both the nonzero init fields (`7/4/5/4`) and the zero offset
fields. That corroborates that the row was not returned as an all-zero word,
but it is only partial readback corroboration: it does not independently prove
that every zero offset field is valid, nor does it supply the missing access
proof. The 257 MHz / GFX corner 2 `660 mV` value remains an offline model
prediction; it is not a measured PM8005 S1 voltage and not an authorized target.

## 3. Actual GX supply dependency order

The pinned source follows this chain:

1. `gdsc_gpu_gx` has `parent-supply = gfx_corner` (`gdsc.c:474-475`). The
   regulator core enables a regulator's parent supply before enabling the
   child (`regulator/core.c:2151-2163`), and disables the parent after the
   child (`core.c:2272-2289`).
2. `gfx_corner` is the CPR4 MMSS regulator. `cpr3_regulator_enable()` enables
   its `vdd_regulator` (PM8005 S1) at `cpr3-regulator.c:4368`, then runs
   `cpr3_regulator_update_ctrl_state()` (line 4384). PM8005 S1 is enabled
   before the VDD target is written and before mem-acc/CPR4 programming.
3. `cpr3_regulator_scale_vdd_voltage()` sets the PM8005/VDD voltage at
   `cpr3-regulator.c:2734` and configures `gfx_mem_acc` at line 2769 on the
   increasing/initial path. Mem-acc selector and mask are
   `[1,1,1,2,2,2,2,2]` and `[1,0]` from the PVT1 `mem-acc-voltage` and
   `corner-acc-map`.
4. `gfx3d_clk_src` has a two-regulator `vdd_class` (`clock-gpu-8998.c:192-203,
   641-657`): `vdd_gpucc` (CPR4 `gfx_corner`) and `vdd_mx` (the shared
   `pm8998_s9_level` `rwmx/id0`). `gpucc_mx_clk` aliases the same MX regulator.
   `clk_prepare()`/`clk_set_rate()` vote through `vote_rate_vdd()`/`update_vdd()`
   (`clock.c:92-93, 189-200, 337, 688-701`). Therefore the GPU must acquire MX
   through one shared RPM owner before preparing the clock that uses its
   `vdd_class`; a private request is not evidence of the global aggregate.
5. On the KGSL path, `kgsl_pwrctrl_enable()` does `pwrrail` then `clk` then
   `axi` (`kgsl_pwrctrl.c:2516-2520`). The regulator list comes from the PVT1
   `regulator-names = ["vddcx","vdd"]`; `_enable_regulators()` walks it forward
   (`1805-1813`) and rollback walks only the already-enabled prefix backward
   (`1809-1811`). Disable follows `ftbl->regulator_disable -> axi -> clk ->
   pwrrail` (`2527-2530`), and the final regulator poll walks the regulator
   array in reverse (`adreno.c:2774-2793`). `gdsc_enable()` also prepares the
   GX root clock before its reset/SW_COLLAPSE sequence when the PVT1
   `force-enable-root-clk` condition applies (`gdsc.c:152-153`).

## 4. Reusable XNU owners and the real first gap

The current GPU branch has the following reusable pieces:

- **SPMI/PMIC:** after `PmicButtons::init()` succeeds, the OnePlus input driver
  owns the shared SPMI arbiter mapping and lock. `spmiReadPairAt()` and the
  locked write primitive are reusable implementation references, but there is
  no PM8005 S1 `qcom,qpnp-regulator` provider and no GPU-path binding to that
  owner. A raw SPMI write is not a regulator provider.
- **Shared MX/RPM:** `cheeseburger_rpm_mx::MxVoteManager` implements the
  reusable single-channel `rwmx/id0` protocol, baseline provenance, demand
  aggregation, ACK/timeout and withdrawal state. It is not wired to a
  production XNU RPM owner in this branch. The main-branch W1/WZ diagnostics
  are useful protocol evidence but are not a shared production owner.
- **Supply/CPR4:** `CheeseburgerGpuSupplyCore.h` provides the PM8005 S1 range
  and target planning, CPR4 v2 offline calculation and mem-acc encoding. It is
  not a regulator/CPR4 driver and does not program hardware.
- **Clocks/GDSC:** no XNU owner yet for `gfx3d_clk_src`, `gdsc_gpu_gx`,
  `gfx_mem_acc`, or the shared PM8005 S1 provider. The GX GDSCR wait fields
  (`0x00282000` in the Linux `gdsc_probe()` contract) are not verified in the
  current XNU runtime snapshot.

Accordingly, the first **actual missing hardware owner** after acknowledging
the existing `PmicButtons` SPMI owner is the PM8005 S1 provider (followed by
the CPR4 controller/calibration owner, mem-acc provider, shared MX binding and
GX clock/GDSC owners). The current branch has no justified hardware write
permit for any of them.

## 5. New offline state machine: `CheeseburgerGpuPowerLeaseCore.h`

`CheeseburgerGpuPowerLeaseCore.h` adds the missing *transaction coordinator*
without duplicating the existing models:

- it calls `assessGpuSupply()` for owner/target admission;
- it requires complete PM8005, CPR4, mem-acc, root-clock and shared-MX
  baselines and a separately known external-consumer state before any action;
- it uses the existing `MxVoteManager` for `Active/vlvl` and `Active/swen`
  demand, ACK, timeout and withdrawal; it never constructs an RPM packet;
- it invokes five injected provider callbacks only; there is no MMIO, SPMI,
  RPM or hardware path in the header;
- it acquires in the verified external dependency order:

```text
PM8005 S1 enable
  -> PM8005 S1 target
  -> CPR4 gfx_corner enable
  -> gfx_mem_acc selector
  -> shared MX demand (rwmx id 0, via MxVoteManager)
  -> gfx3d root clock enable
  -> Ready (the separate A2b GX register sequence is still not executed)
```

- rollback/disable is the reverse order and removes only demands/state owned by
  this transaction:

```text
gfx3d root clock disable
  -> withdraw own shared MX demands and wait for confirmation
  -> restore gfx_mem_acc baseline
  -> disable gfx_corner only if this transaction enabled it
  -> restore PM8005 baseline voltage
  -> disable PM8005 only if this transaction enabled it
```

If MX ACK times out or becomes `Unknown`, if a later key is rejected after an
earlier key was acknowledged, if an authoritative MX baseline becomes unknown,
or if any rollback callback fails, the machine stops at `RetainedUnknown`,
records `retained_mask`, and refuses to retry, zero, or continue unwinding
through the ambiguous resource. A first-key remote rejection leaves no
acknowledged shared vote and therefore rolls back only the already-acquired
lower resources; it does not issue a withdrawal through the manager's terminal
`Rejected` state. A concurrent authoritative baseline observation is preserved
by the existing manager, so withdrawal targets the new external aggregate
rather than a stale pre-acquire snapshot.

The host mock regression in
`tests/macos/cheeseburger_gpu_power_lease_core.cpp` covers already-satisfied
384+128 zero-write operation, lower-baseline apply/withdraw, provider failures
before MX, first- and second-key MX rejection, MX acquire/withdraw timeout,
post-MX provider failure with withdraw, rollback failure, preservation of an
already-enabled PM8005, a changed authoritative baseline, a baseline lost
during hold, and withdrawal rejection. This remains an offline model: a mock
baseline is not a production RPM owner or a hardware permit.

## 6. Remaining unknowns and stop conditions

For the **lowest model levels (180 MHz / GFX corner 1 and 257 MHz / GFX corner
2)**, the four offset fields are not a direct dependency under the pinned
fuse-to-corner map: they map only to GFX corners 5..8 (515..710 MHz). The
unknowns that actually gate a real minimum-level attempt are:

1. access/owner proof for the init and revision fuse observation itself;
2. the actual CPR4 mode/register state left by bootloader/TrustZone, which is
   not observed by A2b.7;
3. the PM8005 S1 actual rail state and a calibrated target generated by a
   permitted CPR4 owner (the model's `660 mV` is only a prediction);
4. shared MX baseline/owner and a confirmed `vlvl`/`swen` transaction path;
5. mem-acc baseline/selector ownership and `gfx3d_clk_src` / GDSC owner,
   including verified GDSCR wait bits and a reversible root-clock state.

No new hardware experiment is ready to run from the current evidence. After an
owner is established and explicitly authorized, the smallest next hardware
step should be a **read-only owner/baseline preflight** (SPMI/PMIC identity,
PM8005 COMMON2, mem-acc/GDSC/clock state through the approved owner); only if
that passes may a single bounded, reversible PM8005 S1 request at the captured
setpoint be considered. Stop immediately on any identity/owner mismatch,
missing or changed baseline, unrecognized external consumer, CX hold overlap,
MX baseline unknown, provider failure, ACK timeout, or GDSCR/root-clock state
mismatch; do not retry, escalate voltage/corner, or touch GX/PLL/reset/clamp
from this state machine.
