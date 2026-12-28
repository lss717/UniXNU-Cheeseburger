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

The active RPM pair is fixed by the TOC identifiers:

- TOC ID `0x67727430`;
- TX FIFO ID `0x61703272`, offset `0x200`, payload `0x6f8` bytes;
- RX FIFO ID `0x72326170`, offset `0x900`, payload `0x6f8` bytes.

A2b23 COM observed the live TOC on-device as
`magic=67727430 count=12 tx=200/6f8 rx=900/6f8`.  It also opened the logical
channel names `rpm_requests` and `glink_ssr` over that same physical pair.

Endpoint roles are now explicit:

| memory | writer | evidence | limit |
| --- | --- | --- | --- |
| TX data `0x778208..0x778900` | AP-side GLINK client | XNU `CheeseburgerRpmRingCore.h` writes `r.tx+8+offset`; Lineage fills TX FIFO | runtime identity not traced |
| TX write index `0x778204` | AP-side GLINK client | Lineage `glink_smem_native_xprt.c:552/593`; XNU writes `r.tx+4` | no trace of which AP-side software last wrote it |
| RX read index `0x778900` | AP-side GLINK client | Lineage `glink_smem_native_xprt.c:473`; XNU writes `r.rx` | same |
| TX read index `0x778200` | RPM peer | G-Link FIFO protocol complement | protocol-derived, not directly observed |
| RX data `0x778908..0x779000` | RPM peer | G-Link FIFO protocol complement | not directly observed |
| RX write index `0x778904` | RPM peer | G-Link FIFO protocol complement | not directly observed |

The 12 TOC entries are logical GLINK channels, not 12 separate physical rings.
The saved A2b23 COM proves the count and the matched RPM pair but does not dump
all 12 entries, so it cannot allocate every logical channel to a physical pair.

## 3. Can existing allocation evidence distinguish same service from same ring?

Partially, but not enough to open a gate.

New bounded static checks:

- the 200908 `rpm.mbn` candidate contains the exact RPM TOC/TX/RX FIFO ID words
  at raw offsets `0x72c4`, `0x276f8`, `0x22d18`, `0x22db8`, `0x22d14` and
  `0x22dc4`; the other extracted candidates do not contain those ID words as
  little-endian immediates;
- `tz.mbn` contains AArch64 `ADRP+ADD` references to the service names
  `rpm_requests` (`0x1c03b8e8`) and `rpm` (`0x1c03b8ec`, `0x1c03ba18`);
- `tz.mbn` contains a 64-bit static data pair `0x778000, 0x77ef00` at file
  offset `0x11c5c0` (VA `0x1c1065c0`), which is consistent with the RPM
  msgram/TOC addresses;
- `tz.mbn` does **not** contain direct little-endian TOC/TX/RX FIFO ID words or
  the four AP/peer index addresses as immediates.  That absence does not prove
  TZ cannot compute an address at runtime.

Thus the physical HLOS<->RPM FIFO pair is established, and other GLINK
endpoints can be separated by transport.  Existing evidence still cannot tell
whether TZ's `rpm_requests` path is dormant, uses a different transport, or
uses the same RPM ring and writes `0x778204`/`0x778900` in the same boot.
Likewise it cannot identify the predecessor AP-side index writer or prove an
explicit release/quiescence handoff.

Do not run another memory-map or index snapshot for this question.  A new
runtime result only has value if it supplies one of:

1. a same-boot writer-identity trace for `0x778204`/`0x778900` (hardware/XPU
   trace or equivalent) or an explicit predecessor release;
2. secure-world/TZ build or runtime channel binding plus a release handshake;
3. a supported read-only current-device XBL/TZ/RPM/ABL body/version identity
   source.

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
