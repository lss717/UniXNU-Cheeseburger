# GPU-A2b.4: PM8005 S1 read-only snapshot and CPR4 v2 offline calculation

Status: offline implementation plus a default-off, single-shot diagnostic for
a later explicitly authorized boot.  This version does not write a PMIC
register, change a regulator voltage, read a fuse, touch RPM/CPR4/mem-acc,
access GPUCC/GCC/CX/GX, or program a clock/reset.  `pmicwr=0` is a code-level
invariant; observer command writes are counted separately as `obswr`.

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

## 2. Temperature-free decode and report-only rules

The FTS426 range from `qpnp-regulator.c` is `320000..1352000` uV with a `4 mV`
set-point step; the PVT1 PM8005 S1 node narrows the usable range to
`516000..1088000` uV.  COMMON2 bytes are little-endian millivolts, so the
decoder preserves the raw 16-bit word and independently reports:

- `step`: whether the decoded set point is aligned to 4 mV;
- `hw`: whether it is inside the FTS426 hardware range;
- `pvt1`: whether it is inside the PVT1 PM8005 S1 range;
- `sw`: whether `0x46` bit 7 reads as set.

The upper limit is decoded with the same endian/MV rule and compared with the
set point.  The mode byte is accepted only as one of the COMMON2 codes `3..7`
with reserved bits clear.  The optional step decode reproduces the driver
formula `4800 kHz * step / (1000 * (2 << delay)) * 10 / 11`, with the pinned
4 mV step (`delay 0..3 -> 8727, 4363, 2181, 1090` uV/us).

A disabled bit, malformed mode, unaligned/out-of-range set point, out-of-range
upper limit, or set point above the upper limit is **reported only**.  There is
no compensating write.  A set-point/software-enable observation is distinct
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

`computeCpr4Offline()` follows the LineageOS `9932c9e3` order: five-bit
sign/magnitude open-loop fuse conversion, MSM8998 partial-binning sentinel
handling, per-combo fuse adjustment, monotonic fuse-corner enforcement,
optional frequency interpolation in the exact fmax-corner order, 4 mV ceiling
rounding, floor/ceiling clipping, scaled-open-loop-as-ceiling, floor-to-
ceiling range lifting, monotonic floor enforcement, and the MSM8998 partial-
binning override.  The original raw fuse words are retained only for the
sentinel override; no real fuse is read by this code.

A synthetic `fusing_rev=1`, raw `[0,3,6,8]` vector yields final open-loop
ceilings `576000,616000,660000,724000,812000,892000,968000,1004000` uV and
initial `pwrlevel 6` / `257 MHz` / GFX corner 2 (`open_loop=616000` uV,
mem-acc selector 1/mask 1).  With interpolation disabled the same vector
yields `660000` uV for the two intermediate corners, proving the branch; the
partial-binning vector `[0x0f,0,0,0]` yields the safe-corner override
`628000` uV.  These are synthetic vectors, not a calibrated device result.

Missing fuse words, an invalid fusing revision, invalid fuse values, missing
calibration owner, missing PM8005 target, missing mem-acc provider, or a
missing MX baseline keep the existing supply blocker chain blocked.  Offline
arithmetic never turns a synthetic result into a write permit.  `mem-acc` is
represented only as the pinned selector/mask mapping; no mem-acc MMIO is
accessed.

## 4. Probe output, acceptance and stop conditions

The diagnostic is default off, selects only with `cb-gpu-a2b4=1`, requires the
exact debug/serial log policy, and is mutually exclusive with w1 and the A1,
A2a/A2a.1/A2a.2/A2a.3, A2b, and A2b.3 probes.  It runs only after `pmic_.init()`
and does not alter input, battery, or torch paths.

Expected success shape is short `CB-GA2B4` lines for gate, board, PMIC,
mapping, exact identity, set point, mode, enable, upper limit, step, summary,
write accounting, and completion.  Stop immediately on wrong board, arbiter or
mapping, ownership change, identity mismatch, read failure, or timeout; do not
retry and do not widen the access set.  The current blocker after this read-only
snapshot is an actual calibration/consumer owner with real fuse evidence and
an approved PM8005 target path; no regulator write or GX request is authorized.
There is no write path to a PMIC peripheral register or GPU resource.
