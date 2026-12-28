# GPU-A2b.23: scoped RPM diagnostic binding and isolated VERSION/OPEN handshake

Status: offline implementation and regression; no device was touched.  This
round changes only the `w1=18` diagnostic path and the shared RPM session
scope.  It does not add a production owner, an RPM vote, a power/clock write,
or a second reader.

## Boundary fix

A2b.22 still stored one static `W1RpmRingIo w1RpmSessionIo` in
`NativeCheeseburgerInput.cpp`.  `w1RpmBindSession()` overwrote that object
before `RpmOwnerSessionCore::bind()` could reject a re-entrant binding.  The
outer scope therefore retained an ops context pointing at the overwritten
object even though the inner bind failed.

A2b.23 removes the static context and the bind helper.  Each call constructs:

```cpp
W1RpmSessionScope scope(op, reg, irq, toc, layout);
```

`scope` owns a private `W1RpmRingIo io_` by value, passes `&io_` to the
reusable `RpmDiagnosticSessionScope<W1RpmRingIo>` template, and calls
`scope_.close()` before returning to the caller.  `close()` clears the core's
callbacks and advances the binding epoch before the caller can release its
`IOMemoryMap`.  A rejected inner scope never owns the outer scope's context and
its destructor does not unbind the outer binding.

All Native W1 entry points (`w1RpmTxAppend`, `w1RpmOpenPoll`,
`w1RpmRequestPoll`, and the VERSION request path) are reached from the single
`cheeseburger-input` `inputThread`.  No IRQ callback or asynchronous work holds
a pointer into a scope.  Re-entry is rejected by the session's live-binding
predicate; cross-thread safety is not claimed for a future production owner,
which must add its own owner lock before `productionTransport()` is enabled.

The VERSION and local OPEN request now both go through `w1RpmTxAppend()`.
`markVersionRequestSent()` and `markLocalOpenSent()` are called while the same
binding is still live.  This fixes the former A2b.22 gap where
`markLocalOpenSent()` ran after the helper had already unbound, so the session
could not reach `openReady()`.

## `w1=18` side-effect audit and isolation

The old common loop ran `w1Load(sample)`, `w1Smem(sample, 18)` and
`w1Restart(sample)` after every numeric probe.  For `w1=18` that meant:

- sample 1 could call `OSKextLoadKextWithIdentifier()` for Wi-Fi kexts through
  `w1Load`;
- samples 2-4 read shared SMEM (`0x778000` and its layout), GCC clock/restart
  registers through `w1Smem` and `w1Restart`, and enumerated extra services.

Those actions are outside the handshake scope.  They are now suppressed when
`probe == 18` (`rpmHandshakeOnly == true`).  The selected path retains the
existing five-sample timing/peak gate and calls only `w1RpmOpen(sample)` for
samples 2, 3 and 4.  The other numeric probes keep their previous behavior.

This is a queue-mutating experiment, not a read-only probe.  The only MMIO the
isolated path is allowed to touch is:

- the RPM TOC page at `0x778000 + (0x7000 - 256)` (256-byte read-only map);
- the RPM ring window at `0x778000` (TX FIFO/TX head and RX tail/queue
  reads/commits);
- the RPM IRQ doorbell at `0x17911008` (mask `1`).

It sends VERSION, VERSION_ACK, OPEN (`rpm_requests`, 13 bytes), and OPEN_ACK
frames, and nothing else.  It does not issue a resource request, does not send
`rwcx`/`rwmx`, does not enable production, and does not touch PMIC, CX/GX,
PLL, resets, MSS, SMMU, firmware or Data.

## Compact on-device evidence

The handshake emits two short line families in addition to the existing
`CB-WV` decode lines:

```text
CB-RG op=<op> bind=<0|1> unbind=<0|1> gen=<n> ep=<n>
CB-RP n=<sample> op=<version|open|poll|done> ...
```

`CB-RG` is emitted only after `scope_.close()` has completed and before the
mapping is released.  `bind=1 unbind=1` and an increasing `ep` prove the
temporary bind/unbind pair; `gen` is the session owner generation.  A late
`unbind=0` or `bind=0` is a stop condition.

`CB-RP ... op=version/open` reports `tx`, `pub`, `irqA`, `irqOk` and `mark`.
`pub=1` is only the local TX head publication; `irqOk=1` is only the local
doorbell write.  They are not peer acknowledgements.  The `CB-WV` ACK lines
report the same TX/IRQ fields for locally generated VERSION_ACK/OPEN_ACK
frames.  The peer-side observations are reported separately as
`peerVerAck` (an incoming VERSION_ACK) and `peerOpenAck` (an incoming
OPEN_ACK); `CB-RP ... op=done` reports `ready`, the final RX tail, `bound=0`,
`gen` and `ep`.  A successful run should show `bound=0` and a tail that advances
only for frames actually consumed; a second poll with no new frame must report
no new messages and unchanged tail.

## Offline coverage

`tests/macos/cheeseburger_rpm_owner_session_core.cpp` now includes:

- a scope-owned context A with a rejected different-mapping B: B has zero
  reads/writes/IRQs, A continues to access A after the caller's source object
  is mutated, and the unbound session performs zero MMIO after A closes;
- a cross-poll VERSION/OPEN handshake using separate short scopes, checking
  TX publication, local IRQ writes, separate peer ACK observation, exact
  RX-tail advancement, no duplicate consumption on an empty poll, and
  `openReady()` after the same-binding local OPEN mark.

## Image and stop conditions

A test image is built separately from the GPU worktree only after Windows and
Mac regressions pass.  The expected command line keeps the existing CPU desktop,
debug/serial, persistent Data mode 2, default 40G seed and addon, and adds
`w1=18` with no A2b14 or other GPU probe.  The exact image path, SHA-256,
bootargs, ADT and COM checks are recorded in the build handoff.  This document
does not claim an on-device result until a separately authorized boot.

Stop immediately on any `bind=0`, unexpected `unbind=0`, `tx != 3`, `pub=0`,
`irqOk=0`, `mark=0`, `bad=1`, `ready=0` after the fourth sample, a bound
session at exit, a tail/value anomaly, a fault/panic, or any observed access
outside the ring/TOC/IRQ whitelist.  A temporary `fastboot boot` is RAM-only;
the rollback is to terminate that boot and return to the existing Android
system without flashing, erasing or changing Data.
