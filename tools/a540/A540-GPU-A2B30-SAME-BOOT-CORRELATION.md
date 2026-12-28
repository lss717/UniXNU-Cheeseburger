# GPU-A2b.30.1: staged v2 capture, XNU receipt validation and read-only build gate

Status: offline implementation, real DarwinBoot/XNU host replay and static
wiring only. No boot image was flashed or started, no phone was touched and no
RPM/GPU/SMMU/PMIC/clock/reset/firmware/Data/Wi-Fi/Bluetooth operation occurred.

## 1. What A2b.30.1 corrects

A2b.30 originally proposed matching a DarwinBoot `Print` line with an XNU
`CB-GA2B30` line.  That is not accepted as independent same-boot evidence:

- the accepted A2b.23 USB COM capture contains zero `DARWINBOOT:` lines;
- no path in this tree proves that UEFI `Print` reaches the XNU USB COM sink;
- a same-process/current-FDT echo cannot be called an independent capture-side
  witness.

A2b.30.1 therefore does **not** require or claim a DarwinBoot serial line.
The same-boot carrier is the current boot's `/chosen` FDT passed by DarwinBoot
to XNU.  XNU verifies that the v2 184-byte record is present, well-formed and
consistent; the per-capture tag is a record identity/integrity token, not an
independent ownership or cross-log proof.

The other correction is the final `GetMemoryMap` to `ExitBootServices` retry
window:

- UEFI time is sampled once before the retry loop;
- each attempt computes the 184-byte record into a preallocated stack buffer;
- no `GetTime`, `Print` or other new boot service call is made inside the
  final-map-to-ExitBootServices block;
- only the attempt whose `ExitBootServices` succeeds copies the staged record
  into the final ADT; a failed attempt cannot leave a competing record;
- `TagFlags=1` when time is unavailable and XNU rejects that record.

## 2. Evidence boundary

Two ownership questions remain separate:

1. **RPM transport handoff**: A2b.26–29 establish UEFI memory-map coverage and
   offline ADT wiring, while predecessor release and firmware/global exclusion
   remain unproven (`predecessor_handoff_proven=false`,
   `firmware_global_exclusion_proven=false`).
2. **GPU ring ownership**: A1/A2a and A2b.1/A2b.14 only sample their bounded
   read-only domains. A2b.23 is a queue-mutating VERSION/OPEN handshake and
   contains no A2b.26 ADT record. None proves a single GPU-ring owner, SMMU
   mapping authority, or GPU power/clock/reset completeness.

Static DT, an empty queue, `w1=0`, a missing second writer, or a matching
same-process echo are never treated as ownership proof.

## 3. A2b.30.1 wire and runtime contract

The existing 184-byte `/chosen/unixnu,rpm-boot-observation-v1` slot and the
A2b.26 v1 record are unchanged.  The new experiment writes version 2 into the
same slot:

- same header/status/target;
- up to 3 memory-map match records;
- bytes `148..155`: per-capture `boot_tag` derived from pre-captured UEFI time,
  `GetMemoryMap` key/version/descriptor stride/count and image base;
- bytes `156..159`: tag flags (zero required);
- bytes `160..179`: reserved zero;
- bytes `180..183`: CRC32 over the first 180 bytes.

DarwinBoot (`cb-gpu-a2b30=1 w1=0`) computes the record into
`RpmObservationRecord[184]` after the accepted `GetMemoryMap` and copies it
only after successful `ExitBootServices`.  The retry loop clear/recomputes the
staged buffer each attempt.  No new DarwinBoot log line is part of acceptance.

XNU (`CheeseburgerGpuA2B30Core.h` / `CheeseburgerGpuA2B30.h`, tag `CB-GA2B30`):

- default off, exact switch `cb-gpu-a2b30=1 w1=0`, one-shot, debug/serial and
  board checks, mutually exclusive with every other GPU probe;
- reads only `/chosen/unixnu-log`, board identity and the observation property;
- has no `IODeviceMemory`, `readMmio`, `writeMmio`, `IOSleep`, `gBS` or `gRT`
  path;
- rejects missing/truncated/bad-magic/bad-version/bad-size/bad-CRC/bad-target/
  bad-counts/bad-tag/clock-unavailable records;
- outputs only a receipt of the v2 record in the current XNU FDT:
  `CB-GA2B30 corr result=ok ver=2 taglo=... taghi=... crc=... desc=... matches=1 overflow=0 exact=1 cover=1 flags=0`
  and `CB-GA2B30 done result=observed fdt=1 mmio=0 writes=0 vote=0`.

## 4. Offline verification and negative cases

`tools/a540/a2b30_same_boot_audit.py` uses the real `board.toml` ADT, actual
DarwinBoot `AdtNode`/correlation writer and actual XNU A2b30 parser.  It
validates:

- two deterministic capture scenes produce different tags and intact v2
  records (`matches=1`, `exact=1`, `cover=1`, CRC accepted);
- clock-unavailable (`TagFlags=1`) is rejected as `bad-correlation-tag`;
- a stale first map-key tag is not retained; the second attempt's record and
  tag are the final parsed record;
- DarwinBoot loop source contract: time captured before loop, no GetTime or
  Print between the final GetMemoryMap and ExitBootServices, staged buffer
  cleared each attempt, copy only after successful ExitBootServices;
- zero placeholder (bad-magic), corrupt CRC (bad-crc);
- XNU receipt line present/one and internally consistent;
- missing receipt, duplicate receipt/tag lines, tag mismatch, CRC mismatch and
  state conflict are rejected;
- every outcome still reports `independent_capture_pairing=false`,
  `ownership_proven=false`, `rpm_handoff_proven=false` and
  `gpu_ring_ownership_proven=false`.

Evidence: `tools/a540/evidence/20g81-a2b30-same-boot-correlation.json`.


## 4.1 Build verification before packing

`scripts/verify-a2b30-build.py` verifies a built diagnostic set without
packing a boot image:

- base kernel and payload-patched kernel both contain `CB-GA2B30`;
- `DarwinBoot.efi` contains `cb-gpu-a2b30=1` and the observation property;
- the final firmware FD contains the exact built `DarwinBoot.efi` bytes inside
  its guided LZMA firmware volume;
- the payload ADT contains one 184-byte zero observation placeholder and
  `/chosen/unixnu-log` reports `debug=1 serial=1 sinks=2`;
- the payload config contains `cb-gpu-a2b30=1 w1=0` plus CPU desktop and
  40G/Data-mode-2/GPU-addon settings within the 1024-byte command-line limit;
- the payload image, ADT, base kernel and patched kernel hashes match
  `payload.json`.

The script records `pending_pack_items`; it does not claim a boot image was
packed, flashed or started.

Verified diagnostic component build on 2026-12-28 (`923ebd0e`, Mac independent
GPU worktree):

- base `kernel.macho`: `e4dc5b75d6a6d535f1667a80bcd80a68f7573a1eeab26e81a38268d5cd0ffd24`;
- extracted payload `kernel.macho`: `85d8bcdfab95d8db94a2856e3c5121a578b1cbae35de1e1d2436359745a0b0a6`;
- extracted payload ADT: `a2e42b754ab1d345593540daf80dbdc800af25cc54f6a902d88eb31a5b2f1e98`;
- `payload.img`: `32f0d14a8f384c0c793c28bf62edec252319d13c784d0c700cccf70dffbee66b`;
- `DarwinBoot.efi`: `58bc1b2a1b9b0a3e966b84faddb66d36096c247a285a70701dfb5ff16e0416ba`;
- firmware `MSM8998PKG_UEFI.fd`: `95fcebb24999bdbeb6cf7f1df9bd87c9f5deabe0f7c0afaa0684048bccc35704`.

The FD check expanded guided LZMA section `106520..+1219437` and found the
exact built DarwinBoot bytes; the payload command line is **1008 bytes + NUL /
1024**, and the extracted ADT contains the zero 184-byte observation slot with
`debug=1 serial=1 sinks=2`.  Evidence:
`tools/a540/evidence/20g81-a2b30-build-verification.json`.

## 5. Next minimal read-only on-device experiment

Proposed switch and display settings:

```text
cb-gpu-a2b30=1 w1=0
debug=true serial=true
```

Use the existing CPU desktop, default 40G seed, Data mode 2 and existing addon.
Do not combine with any other `cb-gpu-*` or `w1` probe.

Minimum acceptance lines from the XNU side:

```text
CB-GA2B30 gate=run requested=1 w1p=1 w1=0 other=0
CB-GA2B30 corr result=ok ver=2 taglo=<8hex> taghi=<8hex> crc=<8hex> desc=<n> matches=1 overflow=0 exact=1 cover=1 flags=0
CB-GA2B30 assess capture=1 exact=1 cover=1 pair=unavailable owner=0 pred=0 global=0 blocker=ownership-not-proven
CB-GA2B30 done result=observed fdt=1 mmio=0 writes=0 vote=0
```

Do not require a `DARWINBOOT:` line; the existing UEFI-to-USB-COM path is not
verified.  The success question is only: **does the current XNU boot receive
an intact v2 DarwinBoot capture record in its own `/chosen` FDT?**  It does not
prove predecessor release, RPM/firmware exclusion, GPU ring ownership or safe
GPU power.

Stop on missing/invalid record, bad tag/CRC/flags, missing or duplicate XNU
receipt lines, `w1!=0`/sibling conflict, wrong board, gate skip, or any line
showing MMIO/write/vote activity.  At the initial component-build stage no boot
image had been packed, flashed or run; the separately authorized packed image
was subsequently tested once, with its negative result recorded below.

## 6. On-device result (2026-12-28): rejected

One RAM-only `fastboot boot` of
`cheeseburger-f91c9f24-20g81-gpu-a2b30-1-readonly.img` was executed with
device serial `16149951`; the fastboot exit code was `0`, the device left
fastboot, and XNU boot `01109443` enumerated on Apple USB COM11.  The
post-return PowerShell metadata script failed to persist the fastboot stdout
transcript, so no exact `Sending/Booting` text is claimed; the exit code and
device transition were observed, and the run was not retried.

For accounting, keep these three dimensions separate:

- v2 delivery and CRC: **pass** (`corr result=ok ver=2`, valid tag/CRC, 184-byte record);
- final UEFI memory-map coverage: **miss** (`matches=0`, `exact=0`, `cover=0`; `done=rejected`);
- ownership: **unknown** (`pair=unavailable`, `owner=0`, `pred=0`, `global=0`).

The only `CB-GA2B30` lines in the 5,987-line capture were:

```text
CB-GA2B30 gate=run requested=1 w1p=1 w1=0 other=0
CB-GA2B30 corr result=ok ver=2 taglo=018f3bee taghi=be7a58d4 crc=55ee8764 desc=63 matches=0 overflow=0 exact=0 cover=0 flags=0
CB-GA2B30 assess capture=1 exact=0 cover=0 pair=unavailable owner=0 pred=0 global=0 blocker=ownership-not-proven
CB-GA2B30 done result=rejected fdt=1 mmio=0 writes=0 vote=0
```

The v2 184-byte record arrived in XNU's `/chosen` FDT and passed syntax/CRC/tag
parsing, but the final UEFI memory map contained 63 descriptors and **zero**
overlapping descriptors for the target `0x778000+0x7000`.  Consequently
`matches=0`, `exact=0`, `cover=0` and `done result=rejected`.  This shows that
the previous static XBL/DTB map assumption did not produce exact same-boot
UEFI memory-map coverage on this real path; it does not show that the hardware
address is unmapped or prove who owns it.  No MMIO, writes or votes occurred
(`mmio=0 writes=0 vote=0`), no panic/900E kernel fault was present, and no
other GPU probe marker was present.

All RPM/GPU gates remain closed.  Do not repeat this exact probe to try to
change its result.  The A2b.31 follow-up (`A540-GPU-A2B31-UEFI-MAP-AND-RPM-HANDOFF.md`)
localizes the miss: the current FD's `RPM MSG RAM` entry is non-runtime
`MMAP_IO`, and `CoreGetMemoryMap` omits non-runtime GCD MMIO entries.  The
on-device evidence is `tools/a540/evidence/20g81-a2b30-on-device.json`; the raw
capture is under
`img/ab-runs/gpu-a2b30-1-readonly-f91c9f24-20261228-2233/on-device-20261228-224044/`.
