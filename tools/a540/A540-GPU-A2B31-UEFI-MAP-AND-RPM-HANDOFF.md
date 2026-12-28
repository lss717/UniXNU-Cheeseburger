# GPU-A2b.31: actual UEFI memory-map path and RPM-handoff follow-up

Status: **offline audit only**.  No image was built, no device was accessed, and no
MMIO, RPM write, power, clock, SMMU, firmware-load, or GPU submission occurred.
Evidence: `tools/a540/evidence/20g81-a2b31-uefi-map-and-rpm-handoff-audit.json`.

## 1. Separate the A2b.30 result

A2b.30 must be recorded as three independent facts:

| Dimension | Result | Evidence |
| --- | --- | --- |
| v2 record delivery and CRC | **pass** | `corr result=ok ver=2`, valid tag/CRC, 184-byte record |
| Final UEFI memory-map coverage | **miss** | `desc=63 matches=0 exact=0 cover=0` |
| Ownership | **unknown** | `pair=unavailable owner=0 pred=0 global=0` |

The first result does not imply the second, and neither implies the third.

## 2. Why the current FD produces `matches=0`

The actual pinned build flow is:

1. `Platforms/Msm8998Pkg/Device/oneplus/cheeseburger/cheeseburger.dsc` includes
   `Platforms/Msm8998Pkg/Msm8998.dsc`; that DSC selects
   `PlatformMemoryMapLib|Silicon/QC/Msm8998/QcomPkg/Library/PlatformMemoryMapLib/PlatformMemoryMapLib.inf`.
2. `PlatformMemoryMapLib.c:63` contains one `"RPM MSG RAM"` entry:
   `0x00778000`, length `0x00008000`, `AddDev`, `MMAP_IO`,
   `UNCACHEABLE`, `MmIO`, `NS_DEVICE`.
3. The actual `MSM8998PKG_UEFI.fd` contains that packed table entry at offset
   `102336` (name plus 72-byte row).  Decoding the row gives
   `0x778000 / 0x8000 / AddDev / EFI_RESOURCE_MEMORY_MAPPED_IO /
   EFI_RESOURCE_ATTRIBUTE_UNCACHEABLE / EfiMemoryMappedIO /
   ARM_MEMORY_REGION_ATTRIBUTE_NONSECURE_DEVICE`.  The FD also contains the
   exact built `DxeCore.efi` bytes in the guided LZMA section.
4. `MemoryInitPeiLib.c` converts the table row into a resource-descriptor HOB
   (`BuildResourceDescriptorHob`) and a memory-allocation HOB
   (`BuildMemoryAllocationHob`).
5. `CoreInitializeGcdServices` maps `EFI_RESOURCE_MEMORY_MAPPED_IO` to
   `EfiGcdMemoryTypeMemoryMappedIo`.  `CoreConvertSpace` puts
   `EFI_MEMORY_RUNTIME` into `Entry->Capabilities` for the GCD add operation,
   but **not** into `Entry->Attributes`; the allocation-HOB path also does not
   set `Attributes`, and only `SystemMemory`/`MoreReliable` allocation HOBs are
   inserted into the legacy `gMemoryMap`.  No selected platform source calls
   `SetMemorySpaceAttributes` or sets `EFI_MEMORY_RUNTIME` on this range.
6. `CoreGetMemoryMap` counts and emits GCD memory-mapped-I/O entries only when
   `GcdMapEntry->Attributes & EFI_MEMORY_RUNTIME` is set.  A non-runtime
   `EfiMemoryMappedIO` GCD range is therefore omitted from the EFI memory map
   returned to DarwinBoot.  The computed `CoreGetMemoryMap` descriptor stride is
   `40 + (8 - 40 % 8) = 48` bytes.

This is consistent with UEFI 2.10 §7.2: `EfiMemoryMappedIO` is included for
the memory-mapped I/O that must be available through runtime services.  The
EFI memory map is not a full-board MMIO directory and is not an ownership
record.  On the actual path, the 0x8000 platform table row is excluded before
the map reaches DarwinBoot, so `matches=0` is expected.

The three address views remain distinct:

- PVT1 active RPM msgram: `0x778000 + 0x7000` (TOC at `0x6f00`);
- XBL static/UEFI reservation wording and current FD platform table:
  `0x778000 + 0x8000`;
- DarwinBoot A2b.30 target: `0x778000 + 0x7000`,
  with exact match required only for `base=0x778000, size=0x7000`.

Even if the 0x8000 platform table entry were emitted as an
`EfiMemoryMappedIO` descriptor, it would produce `matches=1, cover=1, exact=0`,
not an exact match.  The gate was not relaxed.

## 3. Real writer with synthetic 48-byte-strided descriptors

The audit compiles the production `WriteRpmObservationCorrelated` and
`RpmObservationAdd` code from the pinned DarwinBoot source, constructs
synthetic UEFI maps using the actual 48-byte descriptor stride with poison
`0xA5` padding bytes, and feeds each generated 184-byte record to the actual
XNU A2b.30 parser.  All nine scenarios pass their expected results:

| Scenario | matches | exact | cover | capture | XNU capture blocker |
| --- | ---: | ---: | ---: | ---: | --- |
| no overlapping descriptor | 0 | 0 | 0 | 1 | `exact-descriptor-absent` |
| wide cover (`0x770000+0x10000`) | 1 | 0 | 1 | 1 | `exact-descriptor-absent` |
| XBL/FD table (`0x778000+0x8000`) | 1 | 0 | 1 | 1 | `exact-descriptor-absent` |
| exact (`0x778000+0x7000`) | 1 | 1 | 1 | 1 | `none` |
| end exactly at target base | 0 | 0 | 0 | 1 | `exact-descriptor-absent` |
| start exactly at target end | 0 | 0 | 0 | 1 | `exact-descriptor-absent` |
| partial low overlap | 1 | 0 | 0 | 1 | `exact-descriptor-absent` |
| partial high overlap | 1 | 0 | 0 | 1 | `exact-descriptor-absent` |
| 4-entry 48-byte map with poison padding/exact entry | 1 | 1 | 1 | 1 | `none` |

Thus `capture=1` is not equivalent to coverage: it only reflects a syntactically
valid captured record (and no overflow).  The acceptance decision still requires
`exact_descriptor_observed=1`.

## 4. A2b.23 RPM transport: last XNU use and its limits

The existing A2b.23 capture (`boot=020d18ad`, 7,038 captured lines) and the
historical source at `511901b2` show:

- Probe `w1=18` sets `rpmHandshakeOnly=true`; the sample loop runs 0 through 4
  and the last XNU RPM transport entry is `w1RpmOpen(4)`.
- The final logged transport marker is
  `CB-RP n=4 op=done ready=1 ... bound=0 gen=1 ep=8` at capture line 4917.
  No `CB-RP`, `CB-RG`, `CB-WV`, or `CB-W1 sample=` appears after it.
- The last diagnostic scope-close marker is
  `CB-RG op=poll bind=1 unbind=1 gen=1 ep=8` at line 4915.  The next line is
  `CB-WV n=4 after ...` at line 4916.  In the historical `w1RpmOpen` source,
  `w1RpmOpenPoll` returns (destroying its `W1RpmSessionScope` and logging
  `CB-RG`) **before** the two direct `readPair` calls that produce the `after`
  values and the `done` line.  Therefore `unbind=1` alone is not proof that no
  MMIO occurred afterward.  The source does show the two maps are released only
  after the `done` log and the probe-18 loop then ends; the capture contains no
  later marked RPM access.
- `rpmHandshakeOnly` suppresses `w1Load`, `w1Smem`, `w1Restart`, and the
  Wi-Fi-service probe paths.  The historical `511901b2` `unbind()` simply
  clears the local ops/layout and bump epoch; it does not create a firmware
  handoff record and does not perform a hardware ownership transfer.

What this establishes is limited to XNU's own diagnostic: its final logged
sample is `w1RpmOpen(4)`, its final `done` marker reports `bound=0`, and no
later RPM marker is present in that capture.  It does **not** establish that
XBL/ABL, TZ, the RPM peer, or any other firmware client stopped accessing the
same FIFO, and it says nothing about ownership of the separate GPU ring.  The
XNU scope/owner object is a local software exclusion mechanism, not a global
hardware grant.

### Minimal upstream evidence still needed

1. A same-boot predecessor release/quiescence record produced before
   `ExitBootServices` in XBL/ABL that names the same AP-side RPM FIFO and its
   owner/release state; or
2. A hardware XPU/access trace or secure-world/TZ owner/release query covering
   the AP-side RPM index writers for that exact FIFO.

Neither can be obtained from the current XNU layer.  The final UEFI memory map
does not supply it, a GCD hit does not supply it, and the GPU ring remains a
separate ownership question.

## 5. Conclusion and next step

The A2b.30 miss is localized to the non-runtime `EfiMemoryMappedIO` filter in
the actual FD path; it is not evidence for or against a hardware owner.  No new
handheld test is worthwhile for this question: repeating the same probe cannot
produce predecessor-release evidence.  All power, MMIO, RPM-write, and GPU
submission paths remain closed.  The next useful work is to obtain the upstream
handoff/quiescence record or design a read-only upstream observation point,
not another A2b.30/A2b.23 rerun.


## 6. Fastboot metadata helper regression

`scripts/invoke-fastboot-boot.ps1` now records exactly one fastboot invocation
(or a simulated result) into separate raw stdout/stderr files, JSON, text and
exit-code files.  It constructs a `List[string]` for `Set-Content`-style output
instead of the previously broken inline array `+` expression, treats a nonzero
fastboot exit as a preserved result rather than losing metadata, and never
retries the command.  The regression uses `-Simulated` with both exit code 0
and exit code 7 and synthetic multi-line output; it does not invoke fastboot or
touch a device.
