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

## 2. Model corrections required by the source

`CheeseburgerGpuSupplyCore.h` now carries explicit presence bits for
`limitation` (row 41 bits 46:47) and `force_highest_corner` (row 100 bit 45).
Missing fields return `fuse-fields-missing`; they are not silently treated as
zero.  Limitation value 2 returns `unsupported-chip`; value 3 sets
`cpr_allowed_hw=false` and disables interpolation even if the DTB boolean
allows it.  Invalid limitation or force-highest values are rejected.

`force_highest_corner` is applied before partial-binning and preserves every
physical frequency.  Partial-binning sentinel handling now distinguishes
0x0F (next) and 0x0E (safe) parameter sources:

- for `0x0F`, target-quotient parameters come from the next fuse corner while
  floor/open-loop/ceiling still come from the first higher safe corner;
- for `0x0E`, both target-quotient parameters and safe voltages come from the
  first higher safe fuse corner;
- `mem-acc` is applied per physical corner after the override, matching
  `cpr3_mem_acc_init()` call order.

The result records `voltage_source_level`, `quotient_source_level`, and
`partial_binning_override` for traceability.  It always reports
`target_quotients_covered=false`, `aging_covered=false`, and
`calibration_complete=false`.

## 3. Read-path audit: why no hardware fuse probe was added

LineageOS `9932c9e3` `cpr3-util.c` does use direct fuse-block reads:

- `cpr3_map_fuse_base()` maps the DT `fuse_base` region `0x00784000` size
  `0x1000` with `devm_ioremap()`;
- `cpr3_read_fuse_param()` reads 64-bit words with `readq_relaxed(fuse_base +
  row * 8)` and extracts only the named bit range.

The exact fields needed for the complete model are: fusing revision row 39
bits 48:50; limitation row 41 bits 46:47; four init-voltage fields in row 65;
four offset-voltage fields in row 65; aging init quotient difference in row
65 bits 60:63 and row 66 bits 0:3; and force-highest row 100 bit 45.

However, the GPU branch's XNU source has no QFPROM/CPR4 fuse owner or mapping
for `0x00784000`; the only occurrence is the offline constant in
`CheeseburgerGpuSupplyCore.h`.  The DT address and the Android encounter do not
by themselves prove XNU page-table attributes, EL1 access permission, XPU/TZ
policy, or side-effect freedom.  There is no existing verified read interface
in this branch to reuse.

Therefore no hardware probe or image is being built for this round.  The safe
reuse is the already-captured Android dmesg report and its offline parser.

## 4. Minimal future read path and remaining gaps

If a future task explicitly authorizes a new read-only fuse diagnostic, its
minimum prerequisite is to prove:

1. the XNU mapping of exactly `0x00784000..0x00784fff` has device/read-only
   attributes and AP EL1 read permission;
2. XPU/TZ does not block those rows and a read has no side effect;
3. one exclusive owner exists and no existing driver or boot stage is racing
   the same fuse block.

Only after those conditions are documented should a default-off, mutually
exclusive, single-shot diagnostic read masked fields from rows 39, 41, 65, 66
and 100.  It must not scan the region, dump raw fuse rows, or log unrelated
data, and it must never write fuses, program CPR4, touch PMIC/RPM/mem-acc,
GPUCC/CX/GX/PLL/reset, or promote to a write permit.

Even with those fuse fields, full CPR4 calibration is not complete: target
quotients, RO scaling factors, offset-voltage fuse adjustment, aging
initial/measurement adjustment, a CPR4 programming owner, a PM8005 S1 target,
and shared MX baseline remain missing.  The imported JSON and C++ model
therefore stay explicitly at `coverage=open-loop-voltage-only` and
`calibration_complete=false`.