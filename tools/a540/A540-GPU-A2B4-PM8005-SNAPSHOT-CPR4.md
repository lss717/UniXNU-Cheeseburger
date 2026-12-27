# GPU-A2b.4: PM8005 S1 read-only snapshot and CPR4 v2 offline calculation

Status: offline implementation plus a default-off, single-shot diagnostic.  It
does not write a PMIC register, change a regulator voltage, read a fuse, touch
RPM/CPR4/mem-acc, access GPUCC/GCC/CX/GX, or program a clock/reset.
`pmicwr=0` is a code-level invariant; observer command writes are counted
separately as `obswr`.  The A2b.5 correction below changes code/tests/docs only;
it does not justify rebooting for a log-format fix.

## 1. Identity gate and exact read whitelist

The implementation reuses the shared `PmicButtons::core_`, `cnfg_`, `lock_`,
and observer-lane discipline after `pmic_.init()` succeeds.  It does not call
`findApid()` (which has a non-owned-EE fallback), and it finds the APID at
runtime rather than hardcoding APID 1.  Every run rechecks arbiter v3, the
unique PPID `0x514` mapping for SID 5, and owner EE 0.

The type/subtype gate is stricter than A2b.3: only a successful TYPE value
`0x1c` and SUBTYPE value `0x0a` (QPNP FTS426 / FTSMPS2) permits configuration
reads.  A wrong type stops before SUBTYPE and configuration; a wrong subtype
stops before configuration.

The configuration whitelist is the QPNP COMMON2 FTSMPS2 set used by
`qpnp-regulator.c`:

| Offset(s) | Field | Meaning |
| --- | --- | --- |
| `0x40/0x41` | voltage LSB/MSB | little-endian mV set point |
| `0x45` | mode | low 3 bits: bypass/retention/LPM/AUTO/HPM |
| `0x46` bit 7 | software enable | requested enable bit, not measured rail voltage |
| `0x68/0x69` | ULS LSB/MSB | little-endian mV upper limit |
| `0x61` optional | step control | low 2 bits delay code; slew-rate decode |

The two 16-bit fields each use one `EXT_READL` command with byte-count=2
(`bc=len-1` from `spmi-pmic-arb.c:356`, command bits `0..2`).  The dedicated
`spmiReadPairAt()` helper is bounded to two bytes and reads both result bytes
from `RDATA0`; the existing one-byte `spmiReadAt()` calls are unchanged.  One
successful identity+configuration snapshot is at most 2 TYPE/SUBTYPE plus 5
observer commands (voltage pair, mode, enable, upper-limit pair, optional
step) = 7 `obswr`; PMIC peripheral writes remain zero.

The adapter's mapping lock contains only `readMmio()` accesses.  It unlocks
before all observer commands, each of which acquires the shared lock inside
`PmicButtons`, so there is no recursive locked read.  A failure or timeout
stops the sequence immediately and is never retried.

## 2. Decode, board limits, and the A2b.5 erratum

The FTS426 range from `qpnp-regulator.c` is `320000..1352000` uV with a `4 mV`
set-point step; the PVT1 PM8005 S1 node narrows the usable range to
`516000..1088000` uV.  COMMON2 bytes are little-endian millivolts, so the
decoder preserves the raw 16-bit word and independently reports:

- `step`: whether the decoded value is aligned to 4 mV;
- `hw`: whether it is inside the FTS426 hardware range;
- `board`: whether a set point is inside the PVT1 `516000..1088000` uV range;
- `set_in_board`, `set_le_uls`, `uls_covers_board`, `sw_enabled`: separate
  report fields for the board compatibility decision;
- `hardware_config_valid` and `board_config_compatible`: hardware-validity and
  board-compatibility summaries.

**A2b.5 erratum.**  The A2b.4 on-device capture reported
`cfg summary result=upper-limit-range ... pvt1=0`.  That classification was a
bug: `qpnp-regulator.c:1820-1837` checks whether the board maximum exceeds the
hardware ULS (`pdata->max_uV > ULS*1000`), not whether ULS is inside the board
range.  The measured set point was 752 mV, ULS was 1120 mV, and the board
maximum is 1088 mV.  Because `1120 mV >= 1088 mV`, ULS covers the board; the
configuration is compatible and the software-enable bit is clear.  The
historical COM/log files are intentionally left unchanged; they remain raw
evidence of the old image.  The corrected replay reports
`set_in_board=1`, `set_le_uls=1`, `uls_covers_board=1`, `hw=1`,
`compat=1`, `sw=0`, and `result=disabled`.  This does not measure rail voltage
and does not make 752 mV a 257 MHz target.

The upper limit is decoded with the same endian/mV rule.  The mode byte is
accepted only as one of the COMMON2 codes `3..7` with reserved bits clear.
The optional step decode reproduces the driver formula
`4800 kHz * step / (1000 * (2 << delay)) * 10 / 11`, with the pinned 4 mV step
(`delay 0..3 -> 8727, 4363, 2181, 1090` uV/us).

A disabled bit, malformed mode, unaligned/out-of-range set point, upper limit
below the board maximum, or set point above ULS is **reported only**.  There
is no compensating write.  A set-point/software-enable observation is distinct
from actual rail voltage, load state, PMIC power-good, CPR4 calibration, or a
shared MX vote; it must never be used as such.

## 3. PVT1 DTB and CPR4 v2 offline model

The pinned FDT #3 evidence (`20g81-board-inventory.json`) records:

- `qcom,voltage-step = <4000>` and eight corner frequencies
  `180/257/342/414/515/596/670/710 MHz`;
- present boolean properties `qcom,allow-voltage-interpolation` and
  `qcom,cpr-scaled-open-loop-voltage-as-ceiling`;
- `qcom,cpr-corner-fmax-map = [1, 3, 5, 8]` (4/8 fuse-corner mapping);
- floors `516000,516000,532000,584000,632000,672000,712000,756000` uV;
- eight per-combo ceiling rows: combo 0 starts `716000,716000,772000,...`,
  combos 1..7 start `724000,724000,772000,...`, ending at `1088000`;
- all eight fuse adjustment rows `[60000, 0, 0, 0]` uV;
- floor-to-ceiling max range `[40000,40000,40000,40000,40000,40000,50000,50000]`;
- `mem-acc-voltage = [1,1,1,2,2,2,2,2]` and `corner-acc-map = [1,0]`.

`Cpr4FuseWords` now carries explicit presence bits for `limitation` (row 41
bits 46:47) and `force_highest_corner` (row 100 bit 45).  Missing fields return
`fuse-fields-missing` and cannot silently become driver value 0.  Limitation 2
returns `unsupported-chip`; limitation 3 sets `cpr_allowed_hw=false` and
disables interpolation even though the DTB bool is present.  Invalid
limitation/force-highest encodings are rejected.  The public
`computeCpr4Offline()` uses the pinned DTB interpolation policy; a separate
internal helper exists only for deterministic policy tests.

The model follows the LineageOS `9932c9e3` order: five-bit sign/magnitude
open-loop fuse conversion, MSM8998 0x0E/0x0F sentinel handling, per-combo fuse
adjustment, monotonic fuse-corner enforcement, conditional frequency
interpolation in the exact fmax-corner order, 4 mV ceiling rounding,
floor/ceiling clipping, scaled-open-loop-as-ceiling, floor-to-ceiling range
lifting, monotonic floor enforcement, then `force_highest_corner` before
partial-binning.  `0x0F` (next) copies target-quotient parameters from the next
fuse corner while `0x0E` (safe) copies them from the first higher safe fuse
corner; both take floor/open-loop/ceiling from the safe corner.  `mem-acc` is
applied per physical corner after the override, matching `cpr3_mem_acc_init()`.

A synthetic `fusing_rev=1`, raw `[0,3,6,8]` vector yields final open-loop
ceilings `576000,616000,660000,724000,812000,892000,968000,1004000` uV and
initial `pwrlevel 6` / `257 MHz` / GFX corner 2 (`open_loop=616000` uV,
mem-acc selector 1/mask 1).  Actual Android dmesg import is documented in
[A540-GPU-A2B5-CPR4-CALIBRATION.md](A540-GPU-A2B5-CPR4-CALIBRATION.md).

Missing fuse words, missing limitation/force fields, invalid values, missing
calibration owner, missing PM8005 target, missing mem-acc provider, or a missing
MX baseline keep the supply blocker chain blocked.  The model always reports
`coverage=open-loop-voltage-only`, `target_quotients_covered=false`,
`aging_covered=false`, and `calibration_complete=false`; offline arithmetic is
never a write permit.

## 4. Probe output and stopping conditions

The diagnostic is default off, selects only with `cb-gpu-a2b4=1`, requires the
exact debug/serial log policy, and is mutually exclusive with w1 and the A1,
A2a/A2a.1/A2a.2/A2a.3, A2b, and A2b.3 probes.  It runs only after `pmic_.init()`
and does not alter input, battery, or torch paths.

The corrected future log shape separates `board=`, `covers=`, `setb=`, `setle=`,
`ulsb=`, `hw=`, `compat=`, and `sw=`; it is not a reason to repeat the already
completed A2b.4 snapshot.  Stop immediately on wrong board, arbiter or mapping,
ownership change, identity mismatch, read failure, or timeout; do not retry or
widen the access set.  The current blocker after this read-only snapshot is an
actual calibration/consumer owner with real fuse evidence and an approved
PM8005 target path; no regulator write or GX request is authorized.  There is
no write path to a PMIC peripheral register or GPU resource.