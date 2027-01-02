# R2.121 isolated CLQ1 XNU diagnostic

This directory is offline-only. It installs the default-off CLQ1 reader into an
isolated UniXNU source tree; it does not produce a boot image and does not
change the main tree or any vendor PE.

## Gate contract

The existing Native path has:

- `cb-rebs=1` alone: `descPresent` and `bundlePresent` are false, so
  `w1RpmDescDiagPhase()` returns before any TOC/descriptor sample. It is not a
  CLQ1 permission.
- `cb-rebs=1` plus `cb-rpm-desc=1`: the existing gate can reach the `prelocal`
  AP-descriptor path. The existing path caches its first layout in
  `gRpmDescLayoutKnown`, so it is not a two-read TOC experiment.
- CLQ1 requires both exact tokens and is called only from inside the existing
  successful `w1RpmDescDiagPhase()` gate/access branch. It does not add a boot
  token or widen `cb-rebs`.

R2.118 boot-arg budget: base `993/1024` bytes including NUL. Adding
`cb-rpm-desc=1` gives `1007/1024` (17 bytes free); adding both that token and
`cb-rpm-bundle=1` gives `1023/1024` (1 byte free). The single-mode
`cb-rebs=1 + cb-rpm-desc=1` package is therefore the reviewed minimal form.

## What is implemented

- `CheeseburgerRpmLocalQuiescenceCore.h`: 640-byte CLQ1 codec, CRC, A/B ingest
  from the existing 256-byte RHE1 record, and callback-driven C window.
  `CaptureC()` itself invokes the TOC callback twice and the descriptor
  callback twice; no cached layout can satisfy the two-TOC requirement.
- **A** identity: RHE1 fixed Glink image pin, runtime instance/interface
  digests, protocol handles/interface count, nonce and attempt.
- **B** post-EBS: RHE1's successful EBS marker and DarwinBoot preallocated copy.
  This is not a producer-stop or remote-cleanup proof.
- **C** prelocal: two fresh TOC observations, two AP-descriptor samples, local
  write counter checks, modulo ring-wrap arithmetic, TX-empty check, and
  bounded RX-prefix validation when a separately verified prefix provider is
  supplied. In this round `prefixObserved=false`; missing RX bytes remain
  unknown and block `C_COMPLETE`.
- `CheeseburgerRpmLocalQuiescenceXnu.h`: default-off `/chosen` RHE1 ingestion,
  640-byte `CB-CLQ1` COM emission (10 x 64-byte chunks), and the one-shot
  prelocal adapter.
- `patch_clq1_xnu.py`: copies the two headers and inserts the helper/call into
  an isolated `NativeCheeseburgerInput.cpp` copy. It refuses to patch the main
  source root.

No new MMIO address, register, FIFO write, queue clear, USB lifecycle change,
or boot argument is introduced. The only reads are the already-reviewed
`w1RpmReadToc` 256-byte mapping and `w1RpmReadApDescSample` 8-byte descriptor
mappings, repeated within one existing `W1RpmAccessScope`.

## Offline checks

```powershell
..\img\wifi-w0-deps\ziglang\zig.exe c++ -std=c++17 -Wall -Wextra -Werror `
  -I drivers\CheeseburgerInput -I drivers\DarwinBoot\DarwinBootPkg\Driver `
  -I drivers\CheeseburgerUsb -I drivers\CheeseburgerUsb\native `
  tests\macos\cheeseburger_rpm_local_quiescence.cpp `
  -o $env:TEMP\cheeseburger_rpm_local_quiescence.exe
& $env:TEMP\cheeseburger_rpm_local_quiescence.exe

python tests\build\test_cheeseburger_rpm_r2121_clq1.py -v
```

The host core test exercises valid A/B, two distinct TOC callbacks, cached
layout rejection through the two-callback API, wrap math, AP-owned versus peer
movement, local write counter failure, malformed prefixes, stale VERSION_ACK,
normal remote VERSION requests, missing prefixes, CRC and size errors.

An isolated kernel build, if desired on a Mac source tree, is performed only
after applying `patch_clq1_xnu.py` to that copy. This round deliberately does
not package or boot an image: the current RHE1 path does not supply NPA/USB
runtime identity and no safe RX-prefix provider exists, so the parser can at
most return `insufficient_evidence` for a real record.

## Evidence boundary

CLQ1 is not the 64-byte USB FirmwareStop, not the 40-byte RPMTransportCold and
not a REBS event. A clean C window does not prove producer stop, remote reset,
ACK success or global AP FIFO exclusion. R2.107 ETR1 only observes DxeCore
notify dispatch after the GLINK callback returns; `0x4ec0` is the normal local
TX write-index publication; `0x55ec` is an SSR-shaped local clear installed at
`xport+0x80` and is not a general ingress stop. None of these can wait for
already-started callers or prove that an in-flight request has exited.
