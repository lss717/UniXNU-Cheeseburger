# GPU-A2b.28: RPM FIFO allocation, firmware provenance, and EDK2 build compatibility

Status: offline audit implemented, Windows regressions passed, and default
EDK2 compatibility fix implemented in the GPU branch.  No boot image was
packed, no phone was touched, no RPM/PMIC/voltage/clock/reset/Wi-Fi/Data
operation was performed, and both global RPM ownership gates remain closed.

## 1. Firmware candidates versus the currently booted device

The 200908 OPS extraction set is internally consistent:

- source OPS: `cheeseburger_23_O.01_200908.ops`, 4,187,317,760 bytes,
  SHA-256 `5450df4dc1540a627b72f83cdf981aa593eebf7cc45d685d131fde320445d487`;
- all ten extracted candidates match the OPS extraction SHA-256 values;
- the exact extracted files and extraction metadata are recorded in
  `tools/a540/evidence/20g81-a2b28-rpm-fifo-allocation-audit.json`.

Visible candidate version markers are:

| candidate | visible identity | limit |
| --- | --- | --- |
| `xbl.elf` | `BOOT.XF.1.2.2.c1-00034-M8998LZB-2`, OEM `rd-build-106`; embedded TZ marker `TZ.BF.4.0.6-00100` | hash/version of extracted 200908 OPS candidate, not a live XBL body read |
| `tz.mbn` | `TZ.BF.4.0.6-00157`, OEM `CRM` | same |
| `hyp.mbn` | `TZ.BF.4.0.6-00161`, OEM `CRM` | same |
| `rpm.mbn` | `RPM.BF.1.7-00128`, OEM `rd-build-106` | same |
| `abl.elf` | no `QC_IMAGE_VERSION_STRING` / `OEM_IMAGE_VERSION_STRING` marker in the extracted bytes | hash-only candidate identity |
| `pmic.elf` | no such version marker | hash-only candidate identity |

The existing A0 device capture read only GPT metadata from physical partition 4
(`/dev/block/sde`).  It confirms that LUN4 currently has the same `rpm`, `tz`,
`hyp`, `pmic`, `abl` and `devcfg` partition names, start sectors and block
counts as the 200908 `settings.xml`.  It did **not** read any partition body:
`checks.firmware_body_read=false` and all live body hashes are absent.  XBL is
on physical partition 1, which was not captured at all.  Therefore the 200908
files remain hash-verified **candidates**, not a proven match to the currently
booted XBL/TZ/RPM/ABL bodies.  The earlier reminder that MODEM's live segments
match 200908 covers only modem/MDT data and cannot stand in for these images.

## 2. GLINK transport, FIFO pair, and endpoints

PVT1 has exactly one `qcom,glink-rpm-native-xprt` node:

- msgram `0x778000 + 0x7000`;
- TOC at `0x77ef00..0x77f000` (`offset 0x6f00`);
- IRQ register `0x17911008 + 4`, interrupt `0 0xa8 1`, mask `1`.

The other PVT1 native GLINK endpoints for modem, ADSP and DSP are separate
`qcom,glink-smem-native-xprt` transports over `0x86000000 + 0x200000`; SPSS is
a mailbox transport at `0x1d05008`.  They do not share the `0x778000` RPM
msgram window.

The active APSS RPM pair is fixed by the live TOC:

- TOC ID `0x67727430`;
- `RPM_TX_FIFO_ID` `0x61703272` (`ap2r`), descriptor offset `0x200`, size `0x6f8`;
- `RPM_RX_FIFO_ID` `0x72326170` (`r2ap`), descriptor offset `0x900`, size `0x6f8`.

A Linux/Lineage TOC record is `{id, offset, size}`. `offset` points to the
8-byte descriptor (two 32-bit index words) in msgram; `size` is the data FIFO
capacity and does **not** include the 8-byte descriptor. The live `0x6f8`
therefore gives a total slot footprint of `0x6f8 + 8 = 0x700`:

| object | active offset | range |
| --- | ---: | ---: |
| TOC | `0x6f00` | `0x6f00..0x7000` |
| TX descriptor | `0x200` | `0x200..0x208` |
| TX data FIFO | `0x208` | `0x208..0x900` (`0x6f8` bytes) |
| RX descriptor | `0x900` | `0x900..0x908` |
| RX data FIFO | `0x908` | `0x908..0x1000` (`0x6f8` bytes) |

A2b23 COM observed the live TOC on-device as
`magic=67727430 count=12 tx=200/6f8 rx=900/6f8`. It also opened the logical
channel names `rpm_requests` and `glink_ssr` over that same APSS pair.

The 12 TOC entries are **FIFO resource allocations**, not 12 logical GLINK
channels. The live `count=12` matches the candidate RPM image's 12-record
FIFO allocation table for six bidirectional peer links. `rpm_requests` and
`glink_ssr` are logical channels negotiated by OPEN over the APSS pair and do
not add TOC entries.

### 2.1 Candidate RPM firmware allocation table

The 200908 `rpm.mbn` candidate (SHA-256
`3d4a3ba923abdededda71375a3ae3a272ec4e06a4c63ac0a54c83bfdd59cf044`)
contains a referenced six-record link table at image RVA `0x1fd10` and a
12-record FIFO allocation table at image RVA `0x1fdb8`. The candidate's data
at file offset `0x38d20` (RPM image VA `0x29dd3c`) holds the two RVAs
`0x1fd10` and `0x1fdb8`.

Parsing and validation found:

- six link records named `apss`, `mpss`, `lpass`, `dsps`, `tz`, and `spss`,
  each with a unique pair of 32-bit link IDs;
- twelve FIFO allocation records: each ID occurs once, every link pair is
  present, paired host IDs match one another, and every record has size
  `0x6f8`;
- the host IDs are `0, 1, 2, 3, 7, 8` for the six links, consistent with the
  `smem.h` host enumeration (APSS, MPSS, LPASS/Q6, DSPS, TZ, SPSS);
- all twelve occurrences of the little-endian word `0x6f8` in `rpm.mbn` are
  exactly the size fields of these twelve records;
- the static table has no byte-offset fields. `12 * 0x700 = 0x5400` fits
  before the TOC at `0x6f00` (headroom `0x1b00` if packed), but without live
  offsets we cannot verify placement or overlap for the other five peers.

| link | host id | paired ID words | size per FIFO |
| --- | ---: | --- | ---: |
| apss | 0 | `0x72326170`, `0x61703272` | `0x6f8` |
| mpss | 1 | `0x72326d70`, `0x6d703272` | `0x6f8` |
| lpass | 2 | `0x72326164`, `0x61643272` | `0x6f8` |
| dsps | 3 | `0x72327363`, `0x73633272` | `0x6f8` |
| tz | 7 | `0x7232747a`, `0x747a3272` | `0x6f8` |
| spss | 8 | `0x52325350`, `0x53503252` | `0x6f8` |

This is candidate-firmware allocation evidence, not a live full TOC dump. A2b23
confirms live `count=12` and only the APSS pair offsets `0x200/0x900`; it does
not show the other ten runtime TOC entries. The 201203 OTA adds a second local
candidate and is compared below. The candidate table suggests separate
per-peer FIFO IDs (including distinct TZ/SPSS IDs), but it does not prove which
runtime path TZ uses or establish exclusive ownership of the APSS pair.

### 2.2 Client-side static configuration and 201203 OTA comparison

The 201203 OTA archive
`OnePlus5Hydrogen_23_OTA_065_all_2012030353_f743fd2428a00.zip` (2,583,359,039 B;
full archive SHA-256 `6ed7a0c53dbbd804e68b7de64faaa5d4f2fb75585b905303cc7b5df1b4a45acd`,
independently verified) contains both `firmware-update/rpm.mbn` and
`firmware-update/tz.mbn`:

| component | 200908 OPS candidate SHA-256 | 201203 OTA member SHA-256 | version markers |
| --- | --- | --- | --- |
| `rpm.mbn` | `3d4a3ba9...59cf044` | `97500e52...f11bdb` | both `RPM.BF.1.7-00128` |
| `tz.mbn` | `66fdf707...c827335` | `ceea2a0a...1d2612cc54` | both `TZ.BF.4.0.6-00157` |

The whole-image hashes differ even though the visible version strings, the RPM
allocation tables and the TZ `tz2r`/`r2tz` record are identical:

- 200908 RPM `rpm.mbn` is 233,668 B and 201203 RPM is 233,668 B, but their
  full SHA-256 values differ. Their link table (144 B), 12-entry FIFO table
  (144 B) and table-reference slot (8 B) are byte-identical across both:
  link `d520f0d84a4f9a81048ac2f47a40a53cae3d4d29c6b3910df3d03ba36499da78`,
  FIFO `65017a54960c90acba322481037f2c26e03f3920005b0082e52c04d3e9912e5c`.
- 200908 and 201203 `tz.mbn` both contain the adjacent 32-bit pair
  `tz2r=0x747a3272` at file offset `0xea6a8` and `r2tz=0x7232747a` at
  `0xea6ac`, inside the same structured static record context
  `0xea690..0xea6d0` (SHA-256
  `f2952da5530346fb03dbff77eca135b4616f19feb1002b1004a46495b760a396`).
  The context includes inline `RPM`, a pointer to the `rpm` string, the nearby
  label `RPM->TZ IPC Int`, and following values `0x17911004`, `1`, `0xcc`, `1`.
  This is **structured static client configuration**, not a runtime binding.
  Neither TZ candidate contains `ap2r` or `r2ap`, nor any of the other
  non-TZ allocation IDs.

Client/config consistency grading:

| peer | RPM table host | pair | client-side evidence | grade |
| --- | ---: | --- | --- | --- |
| `apss` | 0 | `0x61703272`/`0x72326170` | Linux/Lineage constants + A2b23 live pair | A: confirmed |
| `tz` | 7 | `0x747a3272`/`0x7232747a` | structured TZ static pair in both candidates, no AP IDs | B: static-consistent, runtime unproven |
| `mpss` | 1 | `0x6d703272`/`0x72326d70` | `201203 NON-HLOS /IMAGE/MODEM.B06` structured pair | B: static-consistent, runtime unproven |
| `lpass` | 2 | `0x61643272`/`0x72326164` | `201203 NON-HLOS /IMAGE/ADSP.B05` structured pair | B: static-consistent, runtime unproven |
| `dsps` | 3 | `0x73633272`/`0x72327363` | `201203 NON-HLOS /IMAGE/SLPI_V1.B04` and `SLPI_V2.B04` structured pair | B: static-consistent, runtime unproven |
| `spss` | 8 | `0x53503252`/`0x52325350` | server allocation table only in reviewed local set | C: server-only |

The `tz` result is stronger than a single string or constant, but it does not
prove that `rpm_requests` binds to `tz2r`/`r2tz` at runtime, nor that TZ cannot
also access the APSS pair.

The 201203 OTA `firmware-update/NON-HLOS.bin` (111,333,376 B, SHA-256
`75ff67a0639b4a59dc813873757038d098aab8213da09b38aea6ae80b8cb732d`, matching
the local extracted NON-HLOS set) was walked as FAT16 over all 410 files. It
contains four structured client records with adjacent pairs:

| client file | SHA-256 (abbrev.) | pair and file offset | context SHA-256 |
| --- | --- | --- | --- |
| `/IMAGE/MODEM.B06` | `f31abef5...d281887` | `mp2r=0x6d703272` @ `0xc`, `r2mp=0x72326d70` @ `0x10` | `e1193831...159599fd8` |
| `/IMAGE/ADSP.B05` | `ce8bfc3f...9103c6` | `ad2r=0x61643272` @ `0x14ce64`, `r2ad=0x72326164` @ `0x14ce68` | `ad8c26e9...8464029e` |
| `/IMAGE/SLPI_V1.B04` | `2f4b2c7f...ff11c15` | `sc2r=0x73633272` @ `0xdfd04`, `r2sc=0x72327363` @ `0xdfd08` | `3bed1419...a74dd51` |
| `/IMAGE/SLPI_V2.B04` | `aabb6a3c...f4be8bd8` | `sc2r=0x73633272` @ `0xdfd04`, `r2sc=0x72327363` @ `0xdfd08` | `3bed1419...a74dd51` |

The pairs match the RPM table host/peer allocations for MPSS (1), LPASS (2)
and DSPS (3), and the two SLPI files are alternate client images for the same
DSPS pair. The 200908 OPS NON-HLOS body was not separately parsed; the 200908
and 201203 RPM tables are identical, so these client pairs are consistent with
both candidate tables. No SPSS client record was found in the reviewed
NON-HLOS set; SPSS remains server-table-only. The client records are static
configuration, not runtime binding.

No supported read-only Android interface exposes an RPM/TZ partition full hash
that could distinguish the two same-version candidates; live userspace
fingerprint `2009080001` and the running kernel build matching the 201203 OTA
boot reference are not RPM/TZ body hashes.

The endpoint roles are explicit:

| memory | writer | evidence | limit |
| --- | --- | --- | --- |
| TX data `0x778208..0x778900` | AP-side GLINK client | XNU `CheeseburgerRpmRingCore.h` writes `r.tx+8+offset`; Lineage fills TX FIFO | runtime identity not traced |
| TX write index `0x778204` | AP-side GLINK client | Lineage `glink_smem_native_xprt.c:552/593`; XNU writes `r.tx+4` | no trace of which AP-side software last wrote it |
| RX read index `0x778900` | AP-side GLINK client | Lineage `glink_smem_native_xprt.c:473`; XNU writes `r.rx` | same |
| TX read index `0x778200` | RPM peer | G-Link FIFO protocol complement | protocol-derived, not directly observed |
| RX data `0x778908..0x779000` | RPM peer | G-Link FIFO protocol complement | not directly observed |
| RX write index `0x778904` | RPM peer | G-Link FIFO protocol complement | not directly observed |

## 3. Can existing allocation evidence distinguish same service from same ring?

Partially, but not enough to open a gate.

New bounded static checks:

- the candidate link and 12-entry FIFO allocation tables at image RVAs
  `0x1fd10` and `0x1fdb8` are parsed and validated in
  `a2b28_rpm_fifo_allocation_audit.py`; `count=12` is 12 FIFO resource entries,
  not 12 logical GLINK channels;
- the 200908 `rpm.mbn` candidate contains the exact RPM TOC/TX/RX FIFO ID words
  at raw offsets `0x72c4`, `0x276f8`, `0x22d18`, `0x22db8`, `0x22d14` and
  `0x22dc4`; the other extracted 200908 boot candidates do not contain the AP
  ID words as little-endian immediates;
- `tz.mbn` contains AArch64 `ADRP+ADD` references to the service names
  `rpm_requests` (`0x1c03b8e8`) and `rpm` (`0x1c03b8ec`, `0x1c03ba18`);
- `tz.mbn` contains a 64-bit static data pair `0x778000, 0x77ef00` at file
  offset `0x11c5c0` (VA `0x1c1065c0`), consistent with the RPM msgram/TOC
  addresses;
- **corrected TZ check**: 200908 and 201203 `tz.mbn` contain the paired IDs
  `tz2r` and `r2tz` in the structured static record described in 2.2, but do
  not contain the AP IDs `ap2r`/`r2ap` or the four AP/peer index words. A
  missing AP ID in TZ is not proof that TZ can never compute or access an
  address at runtime.

Thus the physical HLOS<->RPM FIFO pair is established, and separate peer IDs
are visible in the RPM table plus the TZ static client configuration. Existing
evidence still cannot tell whether TZ's `rpm_requests` path uses its static
`r2tz`/`tz2r` pair at runtime, is dormant, uses another transport, or also
writes the APSS FIFO pair. It also cannot identify the predecessor AP-side
index writer or prove an explicit release/quiescence handoff.

Do not run another memory-map or index snapshot for this question. A new
runtime result only has value if it supplies one of:

1. a same-boot writer-identity trace for `0x778204`/`0x778900` (hardware/XPU
   trace or equivalent) or an explicit predecessor release;
2. secure-world/TZ runtime binding or handoff proving whether `rpm_requests`
   actually uses the static `r2tz`/`tz2r` pair, another transport, or the APSS
   pair, plus a release handshake if shared;
3. a supported read-only current-device XBL/TZ/RPM/ABL body/full-hash or signed
   measurement source.

## 4. Default `edk2-msm8998-186b2512` patch compatibility

The default firmware pin is
`lss717/edk2-msm8998@c4cf20d68584d58553a45776f9273d59e026387b`, whose
`Common/edk2` submodule is clean at
`e7aac7fc137e247edad22f7ee53b9a1fba227397`.  This was not local feed
pollution: the submodule blob itself stores
`ArmPkg/Library/DefaultExceptionHandlerLib/AArch64/DefaultExceptionHandler.c`
with CRLF line endings, while the feed patch
`Patches/h237-exception-context.patch` (SHA-256
`1967c81241c8b5f6a70668483423f6fdd1981d9567006987c6800948e6b87109`) is LF.
`git apply --check` therefore rejects the clean tree at line 188.

The GPU branch now calls
`_normalize_legacy_exception_patch_source()` from the `edk2-msm8998` firmware
backend before invoking `build.sh`.  It:

- requires the exact reviewed patch SHA-256;
- rewrites only CRLF line endings in the one `DefaultExceptionHandler.c` file
  to LF, preserving every byte of source semantics;
- refuses mixed line endings and any unknown patch hash;
- does not edit or skip the patch; the upstream `build.sh` still performs its
  own reverse-check / `git apply` before compiling.

The firmware backend also prepends the selected `CLANG_BIN` directory to the
child `PATH`.  The EDK2 tool definition runs `clang -fuse-ld=lld`; putting the
selected prefix first makes a companion AArch64-LTO-capable `ld.lld` resolve
from that prefix instead of an unrelated host linker.  On the build Mac the
pre-existing toolchain had a host-only LLD, so a matching LLD 20.1.8 was built
from the official release source against the installed MacPorts LLVM 20.1.8
and linked at `~/.local/opt/unixnu-edk2/bin/ld.lld`.  This is a local toolchain
dependency, not a committed binary.

The older `--uefi out/feeds/edk2-msm8998-563bfa6d` path remains valid; when its
target file is already LF, the helper is a no-op.

## 5. Verification and artifacts

- Audit/evidence:
  - `tools/a540/a2b28_rpm_fifo_allocation_audit.py`
  - `tools/a540/evidence/20g81-a2b28-rpm-fifo-allocation-audit.json`
  - `tests/a540/test_cheeseburger_gpu_a2b28.py` (6 tests)
- Build compatibility:
  - `scripts/unixnu/firmware.py`
  - `tests/build/test_firmware_toolchain.py` (6 new tests)
- Windows: `tests/a540` 337 OK (1 skipped clang), `tests/build/test_cheeseburger*.py`
  110 OK, and the new firmware compatibility tests 6 OK.
- Mac verification at code commit `b2d51f19`:
  - `tests/a540` 337 OK (8 skipped); `tests/build/test_cheeseburger*.py`
    110 OK (3 skipped); `tests/build/test_firmware_toolchain.py` 13 OK.
  - `drivers/DarwinBoot/Test/test-adt-window.py` PASS (28 refusal cases).
  - `scripts/build-cheeseburger-input.py` PASS; archive SHA-256
    `8b5ffebd1d09b693b8cd6ee7bfb2b0a3c3ffba1c2eed0d5171b96c1614e917b5`.
  - Default `./unixnu build firmware` PASS:
    - `MSM8998PKG_UEFI.fd` SHA-256
      `51aeb298d7eb7b95f5f1dbbb2524a2f73ac86be9e80979fec3023f178d5de23b`;
    - `DarwinBoot.efi` SHA-256
      `deabece05f6cc617b0e1ec9d9bb57c20357272eb4ec9e6f6b5ed8c3236e65350`;
    - final FD contains `FVMAIN_COMPACT.Fv` at `0x8000`; its guided LZMA
      section decompresses exactly to the saved guided dummy, which contains
      `FVMAIN.Fv` at offset `8`; that `FVMAIN.Fv` embeds the exact DarwinBoot
      PE bytes at offset `6604060`, containing both the ADT placeholder name
      and `cb-gpu-a2b26=1`.
  - Old-feed regression
    `./unixnu build firmware --uefi out/feeds/edk2-msm8998-563bfa6d` PASS:
    FD SHA-256 `87f90866b536e126fe838a65854febfb25859af519a0337b3e2370ff8838deb6`,
    DarwinBoot SHA-256
    `fa155a478f4e924229b911b1ff69c8e4a27b3c652ae4eb035882dd32f4a7cf93`
    (identical to A2b27).
  - `./unixnu build package` PASS; `UniXNU.efi` SHA-256
    `697b9c9c082730852240275f305bd66ecbf9c9f08a18073e12c2c5bce90e50e6`.
- Structured build evidence:
  `tools/a540/evidence/20g81-a2b28-edk2-build-verification.json`.
