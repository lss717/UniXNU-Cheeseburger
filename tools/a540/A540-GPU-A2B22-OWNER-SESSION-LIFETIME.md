# GPU-A2b.22: RPM session lifetime, generation leases and W1/production exclusion

Status: offline code, fake-MMIO regression and Mac `-Werror` driver compile.
No image was built, no device was touched, and no RPM request, voltage, clock,
reset, Data or Wi-Fi behavior was changed. Production remains disabled by
default and the main branch is not merged or modified.

## Defects addressed

A2b.21 stored a single static `W1RpmRingIo` context in
`NativeCheeseburgerInput.cpp`.  `w1RpmBindSession()` overwrote that context for
each temporary mapping, while `Open`/`Request` paths released the ring and IRQ
maps without first unregistering the session.  `RpmOwnerSessionCore::bind()`
also retained the callback pointer with no explicit lifetime, and
`enableProduction()` was only a boolean switch.  The old code was safe only
because production remained off; a future handoff could therefore have used a
released mapping or an old transport view.  This round fixes the actual code
instead of relying on that accident.

## Mapping lifetime and lease generations

`RpmOwnerSessionCore` now distinguishes:

- **binding epoch** (`binding_epoch_`): increments on every successful bind and
  on every unbind.  Temporary remapping of the same logical PVT1 layout keeps
  handshake/mailbox protocol state but invalidates every previously acquired
  `RpmTransportLease`.
- **owner generation** (`owner_generation_`): advances on an explicit new-owner
  reset or production disable transition.  `resetForNewOwner()` requires the
  session to be unbound, clears W1 selection and production admission, resets
  the A2b.19/A2b.20 transport and reassembler state, and invalidates all old
  leases.

`bind()` is the W1-diagnostic binding.  It rejects re-entry while another
binding is live, rejects production admission, and only allows a same-layout
temporary remap.  `bindProduction()` requires explicit production admission
and cannot be used after W1 was selected.  `unbind()` clears the callback and
layout immediately and advances `binding_epoch_`; an unbound session cannot
poll, send, receive or submit.  A different logical layout is rejected until
`resetForNewOwner()` is called.

`productionTransport()` now returns a value-type `RpmTransportLease` carrying
`(session, owner_generation, binding_epoch)`.  Every `submit()` and `receive()`
rechecks both tokens and the current bound/production/fault state.  An old
lease therefore cannot submit to a new mapping, cannot consume a new
generation's mailbox, and returns `TransportError` without touching MMIO after
unbind.  `RpmTransportLease` is the only production transport view; the
internal `RpmOwnerDispatchTransport` is no longer exposed directly.

W1 and production are mutually exclusive within one session.  Once a W1
diagnostic binding has been selected, `enableProduction(true)` and
`bindProduction()` fail until `resetForNewOwner()` creates a new owner
generation.  Production cannot bind W1 diagnostic mode, and a live binding
rejects re-entrant bind attempts.

## Native cleanup ordering

`NativeCheeseburgerInput.cpp` now uses a local RAII `W1RpmSessionScope` around
every session use.  Its destructor calls `unbind()` before the caller can
release the temporary `IOMemoryMap`s.  The scope is used by
`w1RpmTxAppend()`, `w1RpmOpenPoll()`, `w1RpmRequestPoll()`, and the sample-2
version-request handshake.  The helper itself is the only place that calls
`w1RpmOwnerSession.bind()`; early returns from poll functions unwind the scope
and unbind automatically.  `w1RpmOpen()`, `w1RpmRequest()`, vote and MSS clock
paths therefore carry no session callback across a released map, while their
W1 diagnostic state and legacy log behavior remain.

The same implementation still preserves the safe handoff rules: a busy
mailbox leaves the copied frame and RX tail untouched; a complete reassembled
reply is committed only once; a published-but-IRQ-failed or head-readback-
unknown TX result stops without retrying; an RX tail commit readback failure
stops without replaying the frame.  IRQ write acceptance and remote peer ACK
remain separate observations: a local IRQ write only reports that the local
notification was issued, not that the peer received or acknowledged it.

## Current-boot rwmx baseline and observation limits

The session can perform pure observations without a baseline: queue index
stability, a single-owner version/open handshake, frame classification, local
TX publication state, IRQ notification state, mailbox/reassembly state, and
received `msg#`/error correlation.  It cannot compute a global target or issue
a safe GPU vote from a client demand alone.

`MxVoteManager`'s value (for example a GPU demand) is only the **local
contribution** of this client.  An accepted `rwmx` request ACK reports that the
RPM accepted the request; it does not report the global aggregate, the actual
rail, or the baseline that existed before this boot.  The pinned LineageOS
lookup path confirms there is no authoritative aggregate query in this
protocol: `rpm_vreg_get_voltage()` returns the software cache, and the RPM read
path receives ACK msg/err only.  Therefore Active/Sleep `rwmx` baseline remains
explicitly unknown until a sole owner observes all contributing requests or a
firmware handoff provides the current aggregate.

## Main compatibility constraint (not merged here)

Read-only main comparison at `235d2084` found:

- main accepts `w1` probes `1..36` and has a `probe == 36` early
  `w1MssPlanPreflight()` path;
- the GPU branch at A2b.22 still accepts `1..34`;
- the GPU branch's A2b14 gate (`cb-gpu-a2b14=1`) suppresses the W1 diagnostic
  block through `a2b14_guard_selected`.

These must be reconciled only in a later explicit merge, without changing main
or Wi-Fi in this round.  The required post-merge invariants are:

1. retain the A2b14 mutual-exclusion guard exactly, so selecting
   `cb-gpu-a2b14=1` still suppresses all W1 diagnostic paths, including new
   `w1=35/36` values;
2. when A2b14 is not selected, retain main's `w1` upper bound `36`;
3. retain main's `probe == 36` `w1MssPlanPreflight()` early-return before the
   normal shared-memory/MBA/MSS path;
4. extend the MBA-start range only as main does (`23..35`), preserve profile
   `34 -> 1`, `35 -> 2`, and preserve the existing 31..35 argument grouping;
5. update the branch's existing regression assertions from `<=34` to the
   merged `<=36` while adding explicit assertions for the A2b14 guard and the
   36/35 paths.  None of those changes are performed in this A2b22 round.

## Regression coverage

`tests/macos/cheeseburger_rpm_owner_session_core.cpp` now additionally covers:

- unbind followed by stale `RpmTransportLease::submit()/receive()` rejection
  with zero new MMIO writes;
- same-ring temporary remap preserving version/open handshake readiness while
  advancing `binding_epoch_` and invalidating the old lease;
- `resetForNewOwner()` advancing owner generation, clearing protocol state and
  invalidating all leases, followed by a fresh production binding;
- re-entry rejection while bound, W1/production mutual exclusion, and W1
  selection remaining sticky until an explicit new-owner reset;
- normal multi-poll handshake, mailbox-full retention, fragmented replies,
  stale-then-valid reply handling, ACK/IRQ failure stop behavior, and the
  previous fake-MMIO/recorded-log replay.

No real RPM request was sent, no voltage/clock/reset/PMU write was added, no
Data or Wi-Fi path was modified, and no image or device run is part of this
round.