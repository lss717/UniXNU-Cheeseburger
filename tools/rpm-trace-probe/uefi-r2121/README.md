# R2.122 isolated CLQ1 diagnostic (refines the R2.121 prototype)

This directory is offline-only. It installs the default-off CLQ1 reader into an
isolated UniXNU source tree; it does not produce a boot image and does not
change the main tree or any vendor PE.

## Correction to R2.121

The R2.121 patch called:

```cpp
capturePreLocal(nonce, tick, false, false, nullptr, 0u, ...);
```

Therefore the real XNU path could not observe any RX payload and could not
distinguish a prequeued `VERSION_ACK` from a normal remote `VERSION` request.
Those ACK/request results existed only in synthetic host fixtures. R2.122
replaces the pre-supplied prefix arguments with a `readPrefix` callback that is
invoked inside `CaptureC()` only between the two real AP-descriptor samples.
The current callback has no reviewed provider, performs no MMIO, and returns
`Attempted=false`, so a non-empty queue remains unknown.

## Gate contract

- `cb-rebs=1` alone does not run the existing C descriptor path: `descPresent`
  and `bundlePresent` are both false, so `w1RpmDescDiagPhase()` returns early.
- `cb-rebs=1` plus `cb-rpm-desc=1` is the minimal existing C gate. The original
  path caches its first layout in `gRpmDescLayoutKnown`, so it performs at most
  one real TOC read. CLQ1 requires both exact tokens and is called only inside
  the existing successful `W1RpmAccessScope`/`gate==Run` branch.
- R2.118 boot-arg budget: base `993/1024` bytes including NUL. Adding
  `cb-rpm-desc=1` gives `1007/1024` (17 bytes free); adding both
  `cb-rpm-desc=1` and `cb-rpm-bundle=1` gives `1023/1024` (1 byte free).
- No existing recorded verify input has exactly `cb-rebs=1 + cb-rpm-desc=1`.
  R2.110/R2.112 used `cb-usbdiag=1 cb-rebs=1 cb-rpm-bundle=1`; R2.118 used
  `cb-rebs=1` only. Do not cite USB-diag or type-5 output as available in the
  minimal combination.

## What is implemented

- `CheeseburgerRpmLocalQuiescenceCore.h`:
  - 640-byte CLQ1 codec and CRC.
  - A/B ingestion from the existing 256-byte RHE1 record.
  - Two fresh TOC callback invocations and two fresh descriptor invocations.
  - A bounded, read-only `PrefixReadRequest` derived from the first real RX
    descriptor: ring offset/length, contiguous first segment, wrapped second
    segment, byte and 32-bit word counts. The model mirrors the read-only part
    of Linux v6.12 `qcom_glink_rpm.c` `rx_avail`/`rx_peek`; it never calls
    `rx_advance` and never writes an index.
  - The `readPrefix` callback is strictly bracketed by `desc1` and `desc2`.
  - A stable zero-length RX queue sets `kCFlagRxDerivedZero` and leaves
    `kCFlagPrefixObserved` clear: no payload bytes were read.
  - A non-empty queue with no provider, a truncated/read-failed callback, or
    a malformed prefix remains incomplete/unknown. A prequeued `VERSION_ACK`
    is falsified only when bytes were actually provided by the in-window
    callback.
- `CheeseburgerRpmLocalQuiescenceXnu.h`: default-off `/chosen` RHE1 ingestion,
  640-byte `CB-CLQ1` COM emission (10 x 64-byte chunks), and the one-shot
  prelocal adapter with callback-based prefix handling.
- `patch_clq1_xnu.py`: copies the two headers and inserts the helper/call into
  an isolated `NativeCheeseburgerInput.cpp` copy. It refuses to patch the main
  source root. The inserted provider is a no-I/O default observation.

## Source availability in the minimal gate

Under `cb-rebs=1 + cb-rpm-desc=1`, source inspection shows:

- RHE1 is present (`RpmHandoffEvidenceGate = RpmEbsGate`) and can provide Glink
  fixed image-pin identity, runtime image/interface digests, handle counts and
  pre/post-EBS markers. It has no NPA runtime instance digest and no
  USBConfigDxe identity.
- The REBS reader is active and its record header includes measured raw PE
  SHA-256 for NpaDxe/GlinkDxe, image base/size, events and callback records.
  These are file/image and callback observations, not a runtime-instance
  certificate or a proof of cleanup/ownership.
- Type-5 packing is disabled without exact `cb-rpm-bundle=1`.
- USB diagnostic output is disabled without exact `cb-usbdiag=1`.
- The project has no approved RX payload mapping. `w1RpmReadToc` maps only the
  256-byte TOC and `w1RpmReadApDescSample` maps only two 8-byte descriptor
  regions. Page adjacency does not grant payload-read permission.

## Offline checks

```powershell
..\img\wifi-w0-deps\ziglang\zig.exe c++ -std=c++17 -Wall -Wextra -Werror `
  -I drivers\CheeseburgerInput -I drivers\DarwinBoot\DarwinBootPkg\Driver `
  -I drivers\CheeseburgerUsb -I drivers\CheeseburgerUsb\native `
  tests\macos\cheeseburger_rpm_local_quiescence.cpp `
  -o $env:TEMP\cheeseburger_rpm_local_quiescence.exe
& $env:TEMP\cheeseburger_rpm_local_quiescence.exe

python tests\build\test_cheeseburger_rpm_r2121_clq1.py -v
python tests\build\test_cheeseburger_rpm_r2122_review.py -v
```

The core tests cover derived-zero semantics, callback order between real
descriptor samples, wraparound split, normal remote VERSION requests, stale
ACK rejection, unavailable/truncated/read-failed providers, mid-window peer
changes, over-capacity queues, malformed prefixes, and C++/Python record
round-trip consistency.

## Evidence boundary

CLQ1 is not the 64-byte USB `FirmwareStop`, not the 40-byte
`RPMTransportCold`, and not a REBS event. A clean C window does not prove
producer stop, in-flight caller exit, remote reset, ACK success or global AP
FIFO exclusion. The fixed GlinkDxe PE has no audited general ingress-stop API;
0x55ec is an SSR-shaped local clear plus deferred flag and is not invoked here.
The next blocking input is exact matching GlinkDxe/GLinkLib source or a
vendor-supported quiesce/release interface for fixed PE SHA-256
`7937a8bba87276ff7a14ef2faa4f0ac9486552c708ac4639ff54e1cffe8c24ba`.
