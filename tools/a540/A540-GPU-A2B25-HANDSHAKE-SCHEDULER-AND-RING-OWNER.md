# GPU-A2b.25: injectable production-handshake scheduler and ring-owner audit

Status: offline implementation, host replay, and Windows/Mac build validation.
No image was built, no device was touched, and no real RPM request, vote,
voltage, clock, reset, or Data operation was performed.

## Closing the Native Run-path gap

A2b.24 left `evaluateA2b24Gate()` logging `runtime-binding-unavailable` even
when its decision was `Run`.  That placeholder is removed.

`CheeseburgerGpuA2B24Core.h` now contains the stepped
`RpmHandshakeOnlyRunner`, whose port is injected through `HandshakePort`
callbacks:

- Native supplies `W1RpmA2b24PortOpen`/`Ops`/`Layout`/`Close`, mapping the
  RPM TOC/ring and IRQ only inside the runner's exclusive claim.  The port
  closes only after `unbind()`.
- Host tests inject `FakeRpmRing` through the same callbacks.
- Native `Run` now calls `w1RpmA2b24HandshakeOnce()`; the function uses the
  same `RpmHandshakeOnlyRunner`, with a bounded 5 s poll loop and `vote=0`.
  The final COM line records peer VERSION/OPEN observations, local OPEN,
  ready, finish result, and any retained `RpmGenerationBlocker`.

The Native evidence constants are deliberately split:

- `kXnuSingleOwnerClaimReady = true`: this branch now wraps every existing
  ring access entry with the same `w1RpmOwnerSession` local claim.
- `kMappingIrqLifetimeProven = true`: the A2b24 port maps inside the claim and
  closes only after unbind.
- `kPredecessorHandoffProven = false`: no bootloader/prior-kernel handoff
  statement is available.
- `kFirmwareGlobalExclusionProven = false`: no proof that the firmware or
  another agent is not touching the shared rings.

The last two false bits keep the Native gate below `Run`; this is not a
substitution of `w1=0` or queue-empty evidence for global exclusion.  The
local claim is explicitly **XNU-internal** only and is not global proof.

## Handshake prerequisites vs resource-vote baseline

Handshake-only admission needs only the conditions for a non-voting
VERSION/OPEN exchange:

1. the AP-side unique reader/writer claim (`W1RpmAccessScope` and the single
   `w1RpmOwnerSession`),
2. predecessor handoff evidence,
3. queue takeover (the runner reads a stable, empty TX/RX pair before its
   first write),
4. mapping and IRQ lifetime (port open under claim, unbind before close).

Active/Sleep `rwmx` baseline is not an input to `GateInputs` and does not
block this handshake.  There is no call chain from
`RpmHandshakeOnlyRunner::start/poll/finish` to `MxVoteManager`,
`MxBaselineSource`, `buildMxRequest`, or `productionTransport()`.  The
session role is `ProductionHandshake`: `productionTransport()` returns no
lease, `rawSubmit()` refuses resource submits, and `sendFrame()` accepts only
VERSION, VERSION_ACK, exact OPEN and OPEN_ACK.  Incoming data/replies are
rejected.  Active/Sleep baseline remains mandatory only for the separate
resource-vote path in `MxVoteManager`; it never enters this handshake path.

## Ring-access audit

Current GPU branch (`CheeseburgerInput` component):

- `NativeCheeseburgerInput.cpp` has direct legacy mappings at
  `0x778000` (ring), `0x778000 + 0x7000 - 256` (TOC alias),
  `cb_smem::rpmTocOffset`, and `0x17911008` (shared IRQ/doorbell alias).
- Direct legacy send/scan helpers remain function-local:
  `w1RpmSendFrame`, `w1RpmScan`, `w1RpmResponse`-style `w1RpmTxAppend`
  wrappers, `w1RpmOpenPoll`, `w1RpmRequestPoll`, `w1RpmReadToc`,
  `w1RpmIrqMap`, and `w1RpmIndices`.
- Every externally reachable top-level ring entry now takes
  `W1RpmAccessScope`: `w1RpmDirectory`, `w1RpmVersion`, `w1RpmOpen`,
  `w1RpmRequest`, `w1RpmVote`, `w1MssClockEnable`,
  `w1MssProxyClockVotes`, and the shared alias path `w1MutexTest`.
  `w1MssMbaStart` has no RPM ring access (it only uses Q6/RMB/restart
  windows), and no helper is called outside a claimed entry.
- The legacy `w1RpmSendFrame` path is therefore still present but reachable
  only through claimed `w1RpmVersion`; the session-based
  `w1RpmTxAppend`/poll wrappers reuse the same `w1RpmOwnerSession`.  There is
  same `w1RpmOwnerSession` object for both paths, not a second owner.
- `CheeseburgerRpmOwnerSessionCore.h`, `CheeseburgerRpmRingCore.h`,
  `CheeseburgerRpmOwnerDispatchCore.h`, and `CheeseburgerGpuA2B24Core.h`
  contain no direct MMIO; they operate only through injected ops/ports.
- `components.toml` includes the RPM/session/handshake headers in the
  `CheeseburgerInput` build; the generic stage-link/A5xx files are not part of
  this component's runtime archive.

Main `21163646`:

- Its compiled `CheeseburgerInput` source list has neither
  `CheeseburgerRpmOwnerSessionCore.h` nor `CheeseburgerGpuA2B24Core.h`.
- It retains the older raw W1 direct paths (`w1RpmSendFrame`, `w1RpmTxAppend`,
  `w1RpmOpen`, `w1RpmRequest`, `w1RpmVote`, and the same TOC/IRQ aliases),
  with no `W1RpmAccessScope` and no new session claim.  Those paths were read
  as comparison evidence only and were not modified.
- A compiled-source scan of all 74 main source entries at `21163646` found the
  RPM ring only in `NativeCheeseburgerInput.cpp`; documentation under
  `drivers/Wcn3990/README.md` describes the old probe behavior but is not a
  compiled transport component.  The main worktree later advanced to
  `8655e5b8`; its diff from `21163646` only adds the Bluetooth TLMM snapshot and
  does not change RPM ring access.

This audit distinguishes the XNU-internal exclusion now implemented on the
GPU branch from a firmware/predecessor handoff.  It does not claim the latter
and does not modify main.

## End-to-end replay and failure coverage

`tests/macos/cheeseburger_rpm_owner_session_core.cpp` exercises the exact
same `RpmHandshakeOnlyRunner` with `FakeRpmRing`:

- gate `Run` -> start VERSION -> peer VERSION request/ACK -> peer RPM OPEN and
  unrelated `glink_ssr` -> local OPEN -> sample-4 peer OPEN_ACK -> `Ready`;
- `VersionAck`/`OpenAck` generation guards reject stale pre-handshake ACKs;
- a competing runner gets `OwnerBusy`, opens no port, and its destructor does
  not tear down the active owner;
- dirty TX/RX state returns `DirtyQueue` with zero writes;
- deadline expiry returns `TimedOut` before any poll MMIO and retains
  `QueueNonEmpty` when the unfinished queue cannot be safely handed off;
- an early-scope return unbinds, disables, closes, and releases the claim;
- after `Ready`, an MX request is rejected with `InvalidArgument` and zero
  ring writes; `productionTransport()` is never valid in handshake mode.

The host replay is the same logic the Native port uses; only the injected
port differs.  The final real-device admission remains zero MMIO until
`kPredecessorHandoffProven` and `kFirmwareGlobalExclusionProven` are supplied
by independent evidence.

## Validation record

The validated implementation commit is `2f68949a` (the documentation-only
follow-up does not change code):

- Windows: `tests/a540` 314/314 PASS; `tests/build/test_cheeseburger*.py`
  110/110 PASS; the Zig C++17 `-Wall -Wextra -Werror` host replay passed all
  A2b.21-A2b.25 suites.
- Mac independent worktree `/Users/lss/ios16/UniXNU-gpu` at `2f68949a`:
  `tests/a540` 314 OK (6 skipped); build tests 110 OK (3 skipped); the Xcode
  C++17 host replay passed all A2b.21-A2b.25 suites.
- The first Mac arm64 build exposed a missing `toc` field in the new
  `W1RpmRingIo` initializer under `-Wmissing-field-initializers`; `2f68949a`
  fixes it.  The repeated `scripts/build-cheeseburger-input.py` passed the
  arm64 iOS `-Werror` object audit and produced
  `build/cheeseburger-input/libCheeseburgerInput.a`, SHA-256
  `f24651907dd4077ef9d7d2a536897854b6b9bf75aee2263e6ec1cd658bb4dced`.
- No image was created, no device was accessed, and no RPM/PMIC/voltage/clock/
  reset/Wi-Fi/Data operation was performed.

## Earliest handoff evidence and new value

The earliest useful evidence locations are:

1. the same-boot bootloader/TrustZone or UEFI RSS/RPM handoff log/resource
   record for the RPM message-RAM ring owner and quiescence;
2. the mainline owner's audited single-transport handoff (the existing
   `SharedRpmOwner`/`MxVoteManager` owner path), not historical `rwmx` ACK
   values and not `w1=0`;
3. a read-only firmware/owner interface that identifies the predecessor
   owner and confirms AP-only ring ownership; if unavailable, remain
   `predecessor-unproven`/`global-access-unproven`.

Compared with A2b.23, this adds implementation-level protection rather than
new hardware data: local owner exclusion for every GPU-branch ring entry,
generation-safe handoff checks, a non-voting handshake role that cannot submit
resources, and an executable Native Run path with the same injected-port
logic proven by fake-MMIO replay.  A2b.23 still supplies the only real-device
VERSION/OPEN timing evidence; no new image is admitted here.
