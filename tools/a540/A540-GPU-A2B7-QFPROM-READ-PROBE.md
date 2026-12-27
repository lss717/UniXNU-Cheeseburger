# GPU-A2b.7: default-off five-row QFPROM/CPR4 fuse read-only probe

Status: default-off kernel adapter and pure host regression are implemented.
This round performs no hardware execution and adds no write path.  Execution is
only for an explicitly authorized test image; the probe maps one page and reads
exactly five 64-bit rows.

## 1. Evidence boundary and reason for this probe

The A2b.6 audit fixed the PVT1 CPR4 `fuse_base` at `0x00784000` with size
`0x1000`, verified that it does not overlap reserved memory, and pinned the
LineageOS `9932c9e3` field layout.  FDT #3 lists eight nodes whose `reg` ranges
overlap this page, including the CPR4 consumer, two CPRH consumers, the CPU OSM
`perfcl_efuse` consumer, DP/HDMI `qfprom_physical` mappings and a QUSB region.
Seven of them are explicitly named fuse/QFPROM/CPR consumers.  Hakios commit
`63fc2b4633bac3af8e57dadab9f5a8d4cb940438` uses `ml_io_map` on the corrected
`0x784000` copy on a sibling Qualcomm target.

That is enough to justify a **default-off read-only diagnostic design**; it is
not proof of this XNU image's runtime XPU/TZ permission or a write permission.
The probe exists to obtain the first masked 20G81 readback, not to program
CPR4, supply rails, clocks, resets, SMMU, firmware or KGSL.

## 2. Boot and resource gate

`CheeseburgerGpuA2B7Core.h` and `CheeseburgerGpuA2B7.h` implement:

- boot argument `cb-gpu-a2b7=1`, default off; any other value is ignored;
- static one-shot `OnceGate`, so repeated entry cannot read again;
- exclusive gate rejecting `w1` (nonzero), `cb-gpu-a1`, `cb-gpu-a2a`,
  `cb-gpu-a2a1`, `cb-gpu-a2a2`, `cb-gpu-a2a3`, `cb-gpu-a2b`, `cb-gpu-a2b3`
  and `cb-gpu-a2b4`;
- exact `/chosen/unixnu-log` debug=1, serial=1, sinks=2 gate;
- exact `oneplus,cheeseburger` plus `qcom,msm8998` ADT board identity;
- `/soc/cpr4-ctrl@5061000` compatible string
  `qcom,cpr4-msm8998-v2-mmss-regulator`;
- fixed 4 KiB page `0x00784000..0x00784fff`;
- exactly rows 39, 41, 65, 66 and 100 at offsets `0x138`, `0x148`, `0x208`,
  `0x210` and `0x320`, each 8-byte aligned and within the page.

The adapter maps only this page using `IODeviceMemory::withRange` with
`kIOMapReadOnly | kIOMapInhibitCache`, performs exactly five 64-bit reads, and
releases the mapping before formatting the summary.  There is no loop, retry,
poll, timeout, write, power vote, clock/reset change, SMMU access, firmware
load, KGSL access or GPU service publication.  The kernel call is placed after
the existing PMIC initialization and is suppressed at startup when A2b.3/A2b.4
or A2b.7 is selected.

## 3. Masked fields and result

Only the named CPR4 fields are extracted from the five reads:

- fusing revision: row 39 bits 48..50;
- limitation: row 41 bits 46..47;
- four init-voltage fields: row 65 bits 39..43, 34..38, 29..33, 24..28;
- four offset-voltage fields: row 65 bits 56..59, 52..55, 48..51, 44..47;
- aging init quotient difference: row 65 bits 60..63 concatenated with row 66
  bits 0..3;
- force-highest: row 100 bit 45.

The expected Android-derived cross-check is revision 2, limitation 0 or 1
(`none` is printed for both), init voltage `7/4/5/4`, and force-highest 0.
Offset raw values are decoded as 4-bit sign/magnitude on a 10,000 uV step, and
the aging value is decoded as 8-bit sign/magnitude.  The summary reports
`reads=5 writes=0` plus `zero=1` only when all four offset fields are zero; that
is a candidate to compare with the log-absence evidence, not an automatic
calibration decision.

No raw fuse rows are logged or placed in the result structure.  The documented
log stages contain only named fields and fixed constants: `stage=gate`,
`stage=board`, `stage=resource`, `stage=map`, `stage=fuse`, `stage=init`,
`stage=offset`, `stage=aging`, `stage=summary`, `stage=done`.

## 4. Stop conditions and remaining gates

Any wrong boot argument, mixed probe argument, log policy mismatch, board or
CPR4 compatible mismatch, invalid resource plan, map failure or repeated entry
ends without a read.  If a mapping or read itself faults on a future authorized
run, the kernel cannot recover inside the probe; the CPU baseline image must be
restarted and the result treated as access-denied/unknown, with no retry.  A
successful read only establishes the five masked values and `writes=0`; it does
not establish a write owner, CPR4 programming path, PM8005 S1 target, shared MX
baseline, GX clock/reset authority, SMMU/PAS 13, firmware or GPU execution.

The probe contains no hardware execution in this commit.  It must not be used
without explicit user authorization for the test image and the order is:
first read only these five rows, then feed the masked result to the A2b.6
capture validator, and only after that decide whether `offset_voltage_fuses_present`
can become true.  This remains not a write path and does not authorize CPR4 or
GX writes.
