# GPU-A2b.5: CPR4 calibration input import and read-path audit

Status: offline implementation and evidence import only.  No new hardware probe,
kernel image, Mac image build, or device access was added in this round.  The
existing A2b.4 on-device logs remain untouched; this round corrects the
`upper-limit-range` interpretation separately and reuses an existing Android
report for the real CPR4 field values.

## 1. Existing device report selected for reuse

The non-sensitive source is the already-captured file
`img/android-dmesg-ramoops.txt` (126,253 bytes, SHA-256
`e9a1651fef88ce220d297c07c2b674149305ddb79469ba2041511c14396681c1`).
It is an Android boot dmesg/ramoops capture, not a new read from the current
XNU session.

Relevant contiguous records:

```text
cpr3_msm8996_mmss_read_fuse_data: gfx_corner: CPR fusing revision = 2
cpr3_msm8996_mmss_read_fuse_data: gfx_corner: CPR limitation = none
cpr3_msm8996_mmss_calculate_open_loop_voltages: gfx_corner: fuse_corner[0] open-loop= 586000 uV
cpr3_msm8996_mmss_calculate_open_loop_voltages: gfx_corner: fuse_corner[1] open-loop= 668000 uV
cpr3_msm8996_mmss_calculate_open_loop_voltages: gfx_corner: fuse_corner[2] open-loop= 802000 uV
cpr3_msm8996_mmss_calculate_open_loop_voltages: gfx_corner: fuse_corner[3] open-loop= 964000 uV
gfx3d_clk_src: set OPP pair(180000000 Hz: 648000 uV)
gfx3d_clk_src: set OPP pair(710000000 Hz: 964000 uV)
cpr3_regulator_init_ctrl: gfx: Default CPR mode = closed-loop
```

The script `tools/a540/parse_android_cpr4_dmesg.py` parses only these named
records and writes `tools/a540/evidence/20g81-android-cpr4-observation.json`.
It never records raw fuse rows or unrelated log content.

Derived non-sensitive inputs:

- fusing revision: `2`; limitation label `none` (driver value 0; the driver
  prints the same log for raw 0/1, both of which behave as none);
- pre-adjustment fuse-corner generator voltages: `[586000, 668000, 802000,
  964000]` uV.  Inverting the five-bit sign/magnitude conversion against the
  V2 references reconstructs `init_voltage = [7, 4, 5, 4]`; no sentinel is
  indicated;
- `force_highest_corner = 0`: the 180 MHz OPP is 648000 uV while the 710 MHz
  OPP is 964000 uV.  If force-highest were set, the driver would copy corner 7
  (964000 uV) to every lower corner and both endpoints would match.  The
  nonzero-info log `Fusing requires all operation at the highest corner` is
  also absent.  Therefore the field is marked present with value 0 rather than
  defaulted from a missing structure field.

Applying the pinned PVT1 DTB `[60000, 0, 0, 0]` fuse adjustment yields
`[646000, 668000, 802000, 964000]` uV before interpolation.  The independent
offline reference produces the following final eight-level voltage plan:

| GFX corner | Frequency (Hz) | Open-loop (uV) | Floor (uV) | mem-acc selector/mask |
| --- | ---: | ---: | ---: | --- |
| 1 | 180000000 | 648000 | 608000 | 1 / 1 |
| 2 | 257000000 | 660000 | 620000 | 1 / 1 |
| 3 | 342000000 | 668000 | 628000 | 1 / 1 |
| 4 | 414000000 | 724000 | 684000 | 2 / 0 |
| 5 | 515000000 | 804000 | 764000 | 2 / 0 |
| 6 | 596000000 | 872000 | 832000 | 2 / 0 |
| 7 | 670000000 | 932000 | 884000 | 2 / 0 |
| 8 | 710000000 | 964000 | 916000 | 2 / 0 |

The endpoints independently match the Android OPP pair (180 MHz = 648000 uV,
710 MHz = 964000 uV).  The initial `qcom,initial-pwrlevel = <6>` maps to
257 MHz / GFX corner 2, for which this voltage plan gives `open_loop = 660000`
uV and mem-acc selector 1/mask 1.  This is an imported voltage plan, not a
claimed live CPR4 state or an actual PM8005 target.

## 2. CPR4 target-quotient, RO-scaling, offset and aging model

`CheeseburgerGpuSupplyCore.h` now carries explicit presence bits for
`limitation` (row 41 bits 46:47), `force_highest_corner` (row 100 bit 45),
the four 4-bit offset-voltage fuse fields, the 8-bit aging init-quotient
difference field and the runtime aging measurement.  Missing fields return
`fuse-fields-missing` or leave the corresponding stage explicitly incomplete;
they are never silently treated as zero.

### 2.1 Pinned PVT1 DTB target-quotient data

`board_inventory.py` now exports the exact `qcom,cpr-target-quotients`
(8 corners x 16 ROs) and `qcom,cpr-ro-scaling-factor` tables from FDT #3:

```text
target_quotients_by_corner (corner 0..7):
0: 0 0 0 0 331 357 0 0 0 0 0 0 0 0 115 0
1: 0 0 0 0 467 500 0 0 0 0 0 0 0 0 199 0
2: 0 0 0 0 628 665 0 0 0 0 0 0 0 0 290 0
3: 0 0 0 0 762 805 0 0 0 0 0 0 0 0 397 0
4: 0 0 0 0 964 1013 0 0 0 0 1143 0 1138 1055 0 0
5: 0 0 0 0 0 0 0 0 0 0 1306 0 1289 1168 0 0
6: 0 0 0 0 0 0 0 0 0 0 1468 0 1429 1256 0 0
7: 0 0 0 0 0 0 0 0 0 0 1627 0 1578 1353 0 0
RO scaling factor (identical for all 8 corners):
  0 0 0 0 2377 2571 0 0 0 0 2168 0 2209 1849 1997 0
qcom,cpr-closed-loop-voltage-adjustment (all 8 fuse combos):
  90000 38000 28000 8000 0 29000 11000 0 uV
qcom,cpr-fused-closed-loop-voltage-adjustment-map:
  0 0 0 0 1 2 3 4
```

The reverse-engineered order in LineageOS 9932c9e3 `cpr3-util.c` is preserved:

1. `cpr3_adjust_target_quotients()` first applies the explicit DT adjustment.
   For every nonzero target quotient it adds
   `cpr3_quot_adjustment(ro_scale, volt_adjust)` = truncating
   `sign * abs(ro_scale) * abs(volt_adjust) / 1,000,000`, then enforces
   increasing quotient monotonicity.
2. When all four offset fuses are present, `cpr3_apply_closed_loop_offset_voltages()`
   resets the voltage-adjustment array, maps corners 5..8 to fuse corners
   1..4, converts each 4-bit sign/magnitude field with reference 0 and a
   10,000 uV step, and applies the result with `cpr3_quot_adjustment()`.
   Increasing monotonicity is selected only if any mapped corner adjustment is
   positive; otherwise decreasing monotonicity is selected.
3. `cpr3_msm8998_partial_binning_override()` then copies the already-adjusted
   `target_quot` and `ro_scale` arrays from the quotient-source corner while
   the voltage fields continue to come from the voltage-source corner.  The
   `0x0F` next and `0x0E` safe distinctions are unchanged.
4. Aging is applied after the partial-binning override.  PVT1 sets
   `qcom,allow-aging-voltage-adjustment = <0>`,
   `qcom,allow-aging-open-loop-voltage-adjustment = <1>`,
   `qcom,cpr-aging-ro-scaling-factor = <1620>`,
   `qcom,cpr-aging-max-voltage-adjustment = <15000>`, aging reference corner
   8 and aging reference voltage 1088000 uV.  Because the policy explicitly
   disables aging, no runtime aging adjustment is applied and the disabled
   policy is marked `aging_covered=true`; this is not a claim that an aging
   calibration fuse or measurement was observed.
5. If a future or synthetic policy enables aging, both the 8-bit init quotient
   difference fuse (row 65 bits 60:63 concatenated with row 66 bits 0:3,
   sign/magnitude, scale 1) and a measured quotient difference are required.
   The derived voltage is `cpr3_voltage_adjustment(1620, measured - init)` capped
   at 15000 uV; target quotients receive `cpr3_quot_adjustment(ro_scale, value)`.
   Missing either input leaves `aging_covered=false` and
   `target_quotients_covered=false`; no zero default is substituted.

Applying the explicit adjustment to the actual DTB data produces the following
DT-only intermediate target quotients (all zero entries omitted):

```text
corner 0: RO4=544 RO5=588 RO14=294
corner 1: RO4=557 RO5=597 RO14=294
corner 2: RO4=694 RO5=736 RO14=345
corner 3: RO4=781 RO5=825 RO14=412
corner 4: RO4=964 RO5=1013 RO10=1143 RO12=1138 RO13=1055
corner 5: RO10=1368 RO12=1353 RO13=1221
corner 6: RO10=1491 RO12=1453 RO13=1276
corner 7: RO10=1627 RO12=1578 RO13=1353
```

The Android dmesg does not contain the four offset-voltage fuse values, so the
fused step and final quotient table are deliberately left unverified:
`offset_voltage_fuses_present=false`, `target_quotients_covered=false`,
`coverage=open-loop-voltage-only`, `aging_covered=true` (disabled policy), and
`calibration_complete=false`.  The importer emits the same intermediate table
under `reference_target_quotients.target_quotients_after_explicit_adjustment`
and sets `target_quotients_final=null` plus explicit missing-field reasons.
This imported value is an offline reference only, not a live CPR4 state, a
PM8005 target or a write permit.

`force_highest_corner` is still applied before partial binning and preserves
every physical frequency.  Limitation value 2 returns `unsupported-chip`;
value 3 sets `cpr_allowed_hw=false` and disables interpolation even when the
DTB boolean allows it.  `mem-acc` is applied per physical corner after the
override, matching `cpr3_mem_acc_init()` call order.

## 3. Read-path audit: why no hardware fuse probe was added

LineageOS `9932c9e3` `cpr3-util.c` uses direct fuse-block reads:

- `cpr3_map_fuse_base()` maps the DT `fuse_base` region `0x00784000` size
  `0x1000` with `devm_ioremap()`;
- `cpr3_read_fuse_param()` reads 64-bit words with `readq_relaxed(fuse_base +
  row * 8)` and extracts only the named bit range.

The exact fields still needed are fusing revision row 39 bits 48:50; limitation
row 41 bits 46:47; four init-voltage fields in row 65; four offset-voltage
fields in row 65 bits 56:59, 52:55, 48:51 and 44:47; aging init quotient
difference row 65 bits 60:63 plus row 66 bits 0:3; and force-highest row 100
bit 45.  The current GPU branch has no QFPROM/CPR4 fuse owner or mapping for
`0x00784000`; the address and Android encounter cannot prove XNU page-table
attributes, EL1/XPU/TZ permission or side-effect freedom.

Therefore no hardware probe, fuse probe or image was added in this round.  The safe
reuse remains the already-captured Android report and its offline parser.  The
no-hardware-probe statement applies to this round; any future probe needs the
explicit mapping, permission, ownership and side-effect evidence above.

## 4. Minimal future read path and remaining gaps

If a future task explicitly authorizes a new read-only fuse diagnostic, its
minimum prerequisite is to prove:

1. the XNU mapping of exactly `0x00784000..0x00784fff` has device/read-only
   attributes and AP EL1 read permission;
2. XPU/TZ does not block those rows and a read has no side effect;
3. one exclusive owner exists and no existing driver or boot stage is racing
   the same fuse block.

Only then should a default-off, mutually exclusive, single-shot diagnostic read
masked fields from rows 39, 41, 65, 66 and 100.  It must not scan the region,
dump raw fuse rows, log unrelated data, write fuses, program CPR4, touch
PMIC/RPM/mem-acc/GPUCC/CX/GX/PLL/reset, or promote to a write permit.

Even with those fuse fields, full CPR4 calibration is not complete.  The
remaining blockers are: the actual four offset-voltage fuse words (so the
fused target quotient table and monotonic direction remain unverified), the
aging init quotient difference and measurement only if aging is enabled (the
actual PVT1 DTB disables it), a CPR4 calibration/programming owner, PM8005 S1
target voltage and write authority, a shared MX baseline, and mem-acc/GX
clock/GDSC owners.  `calibration_complete=false` and `write_permit=false`
therefore remain explicit in both the C++ model and importer evidence.
