# GPU-A2b.6: CPR4/QFPROM read-path audit and masked fuse-capture contract

Status: offline source/evidence audit and pure-Python validation only.  No
hardware probe, no kernel probe, no image, no device access, no MMIO mapping and
no write path were added in this round.

## 1. What is now pinned

The PVT1 FDT exposes the CPR4 `fuse_base` at `0x00784000` with size `0x1000`
(`0x00784000..0x00784fff`).  It does not overlap any `reserved-memory` region
in the generated board inventory.  The CPR4 holder is
`/soc/cpr4-ctrl@5061000/thread@0/regulator`; chip ID is `0x05040001`.

LineageOS `9932c9e3` is pinned by source hash:

- `drivers/regulator/cpr3-mmss-regulator.c` SHA-256
  `c799cd7cf4cc8c6af50a16e775a1d2ccd5bd85f004a43689fb566f3b99095294`
- `drivers/regulator/cpr3-util.c` SHA-256
  `8c2be0494cb5e23af8744b9b113d45b6302345f0ebf3973c671e792a95ef5c69`

The exact named fields needed by the offline CPR4 model are:

| Field | Row | Bits |
|---|---:|---:|
| fusing revision | 39 | 48..50 |
| limitation | 41 | 46..47 |
| init voltage, fuse corners 0..3 | 65 | 39..43, 34..38, 29..33, 24..28 |
| offset voltage, fuse corners 0..3 | 65 | 56..59, 52..55, 48..51, 44..47 |
| aging init quotient difference | 65 + 66 | 65:60..63 concatenated with 66:0..3 |
| force highest corner | 100 | 45 |

`cpr3_map_fuse_base()` maps the DT `fuse_base` region with `devm_ioremap()`;
`cpr3_read_fuse_param()` reads individual 64-bit rows with `readq_relaxed()`.
The fields are extracted with `cpr3_read_fuse_param()` and are never scanned or
copied into the repository as raw fuse rows.

## 2. Sibling implementation reference is useful but not permission proof

Hakios main is pinned at commit `63fc2b4633bac3af8e57dadab9f5a8d4cb940438`.
Its `drivers/gpu/hakios.adreno.c` has SHA-256
`bc7a4c255364dbf0efa23ecdf933c6a2ddbd973c9339b2646afd9e2dbc730645`.
The file:

- declares `ml_io_map()` and maps a block at `0x00780000` with size `0x7000`;
- defines `QFPROM_CORRECTED` as `0x4000`, making the corrected copy
  `0x00780000 + 0x4000 = 0x00784000`;
- reads bytes from `QFPROM_CORRECTED + QFPROM_GPU_SPEED_BIN` and
  `QFPROM_CORRECTED + QFPROM_GPU_GAMING_BIN` after mapping.

That is a working implementation on the sibling SC7280/Adreno-642L target under
its hypervisor, not proof that the MSM8998 20G81 XNU execution environment has
the same XPU/TZ permission, page attributes or exclusive ownership.  It is
recorded only as a mapping/read-pattern precedent.

## 3. Android dmesg is only a candidate-zero cross-check

`img/android-dmesg-ramoops.txt` contains the graphics CPR sequence
(fusing revision 2, limitation `none`, four open-loop values and OPP endpoints)
but contains zero
`cpr3_msm8996_mmss_adjust_target_quotients: gfx_corner: fuse_corner[N] offset=`
lines.  The driver logs that message only when a converted offset is nonzero.
Therefore the log absence is classified as:

`candidate-zero-from-log-absence`

It is **not** accepted as a hardware fuse value: the log has mixed continuation
records and no proof of complete capture, and absence does not substitute for a
masked read of the four fields.  The capture validator treats all-zero offsets
as a cross-check hint only; it never marks a capture accepted without the
explicit access proof below.

## 4. Masked capture contract

`tools/a540/cpr4_fuse_capture.py` validates an externally captured object whose
`rows` object contains exactly the five rows `39`, `41`, `65`, `66` and `100`.
It rejects:

- missing or extra rows (region scan / raw-dump behavior);
- duplicate JSON keys, non-integers or values outside 64 bits;
- wrong board, chip ID, fuse base or fuse size;
- any write, region scan, unknown owner, missing XPU/TZ proof, missing
  single-owner proof or wrong requested-row set;
- cross-check mismatches against the existing Android observation.

Only an accepted capture produces `model_input` suitable for the C++ CPR4
offline model.  The JSON report contains named fields and `offset_voltage_uv`
plus `fused_closed_loop_adjustment_by_corner_uv`, but never raw fuse rows:

```sh
python3 tools/a540/cpr4_fuse_capture.py \
  --capture /path/outside/git/masked-fuse-capture.json \
  --android-observation tools/a540/evidence/20g81-android-cpr4-observation.json \
  --output /path/outside/git/masked-fuse-result.json
```

The capture input must carry the exact access proof that was established before
the read, including `access_mode=read-only`, `writes=0`, `region_scan=false`, a
concrete mapping owner, and `xpu_tz_read_permission_proven=true` and
`single_owner_no_race=true`.  The tool does not perform a read itself.

## 5. Current qualification and next gate

`tools/a540/qfprom_read_path_audit.py` regenerates
`tools/a540/evidence/20g81-cpr4-fuse-read-path.json` from the board report,
pinned Lineage source, pinned Hakios reference and Android dmesg.  Its result is:

- `hardware_read_allowed=false`
- `no_hardware_probe_added=true`
- blockers:
  1. `msm8998-xnu-qfprom-mapping-attributes-unverified`
  2. `msm8998-el1-xpu-tz-read-permission-unverified`
  3. `msm8998-single-owner-and-race-freedom-unverified`
  4. `no-masked-five-row-capture-from-20g81-hardware`

No kernel or image change is made while these blockers remain.  Before a
default-off, mutually-exclusive, read-only diagnostic is considered, the target
must prove mapping attributes, EL1/XPU/TZ read permission, no read side effect
and one owner/no concurrent reader for this exact 4 KiB window.  If that gate is
approved, the only read is the five named rows in one bounded transaction; its
masked result must pass `cpr4_fuse_capture.py` before the CPR4 model may mark
`offset_voltage_fuses_present=true`.  Even then, CPR4 programming, PM8005 S1
target writes, shared MX voting, GX power/reset and KGSL/SMMU/PAS 13 remain
separate, unauthorized gates.
