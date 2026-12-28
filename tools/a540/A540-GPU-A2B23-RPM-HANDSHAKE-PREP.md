# GPU-A2b.23: scoped RPM diagnostic binding and isolated VERSION/OPEN handshake

Status: offline implementation plus one separately authorized on-device
VERSION/OPEN handshake pass.  This round changes only the `w1=18` diagnostic
path and the shared RPM session scope.  It does not add a production owner,
an RPM vote, a power/clock write, or a second reader.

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

The GPU-branch commit is `511901b236cb58280018c018643ee0a7248bf41c`.  Windows
validation passed `303/303` `tests/a540`, `110/110`
`tests/build/test_cheeseburger*.py`, the Zig `-Wall -Wextra -Werror` session
host test (including the A2b.23 scope/handshake PASS), and `git diff --check`.
Mac validation passed `303 OK` (6 external-input skips) and `110 OK` (3
platform skips), and `scripts/build-cheeseburger-input.py` passed the native
arm64 `-Werror` object audit and all 29 host cores (archive SHA-256
`b7a1237b4eb36797acd29087944d8b2d7bef789019a704903e5786976b17422c`).

The independent temporary boot image is recorded at
`img/ab-runs/gpu-a2b23-handshake-511901b2-20261228-1137/cheeseburger-511901b2-20g81-gpu-a2b23-handshake.img`
(81,383,424 bytes, SHA-256
`ca898a02f077b3d9346e604aa42b262799238e495000d583fc7df4231bfc17f6`).  Its
embedded payload/kernel/ADT/trust-cache and source matches are true in
`verify.json`; `image-check.json` records ADT board id `oneplus,cheeseburger`,
`debug=1`, `serial=1`, `sinks=2`, and `w1=18` as the only `w1` argument with
no `cb-gpu-*` argument.  The final command line is 995 bytes including NUL
(limit 1024), with `cufsroot=1`, `offline-scaler-cpu=1`,
`sheng-data-persist=2`, `gpu-addon=1`, and the default
`cheeseburger-20G81-firstinstall-40g.dbr` seed.  `probe-evidence.txt` contains
the embedded `CB-RG`/`CB-RP`/`CB-WV` templates; `build-info.json` records all
build commands and hashes, and `sha256.txt` was checked byte-for-byte after
copying to Windows.  The Mac worktree was restored to a clean board.toml and
the build is RAM-only.

## On-device result (2026-12-28, separately authorized once)

One RAM-only `fastboot -s 16149951 boot` used the image above (rc 0, 12,208
ms).  COM11 (Apple USB serial `140493B4-A55B-593F-A96A-77EFFEDD7BA4`) captured
5,493 UXNL1 frames / 5,290,449 payload bytes / 7,038 lines.  UXNL sequence
numbers 5..5497 are contiguous.  One USB byte gap was reported at sequence
2773 (180 bytes), but all three A2b23 probe frames (2803, 3141 and 3476) and
all five `CB-W1 sample=` frames were captured; heartbeat capture has three
missing IDs (`6`, `687`, `1383`) and 4,827 captured heartbeats, all stage=18
with err=0.

The actual handshake lines were:

```text
CB-RP n=2 op=version tx=3 pub=1 irqA=1 irqOk=1 mark=1
CB-RG op=version bind=1 unbind=1 gen=1 ep=2
CB-RP n=3 op=poll ... bad=0 peerVerAck=1 localVerAck=1 peerOpenAck=0 gen=1 ep=3
CB-RG op=poll bind=1 unbind=1 gen=1 ep=4
CB-RP n=3 op=open tx=3 pub=1 irqA=1 irqOk=1 mark=1
CB-RG op=open bind=1 unbind=1 gen=1 ep=6
CB-RP n=3 op=done ready=0 peerVerAck=1 peerOpenAck=0 ... rxTail=40/48 bound=0 gen=1 ep=6
CB-RP n=4 op=poll ... bad=0 peerVerAck=1 peerOpenAck=1 gen=1 ep=7
CB-RG op=poll bind=1 unbind=1 gen=1 ep=8
CB-RP n=4 op=done ready=1 peerVerAck=1 peerOpenAck=1 ... rxTail=48/48 bound=0 gen=1 ep=8
```

A2b.31 later checked the exact ordering at `511901b2`: the last `CB-RG
op=poll unbind=1` is emitted by the poll scope destructor, but `w1RpmOpen`
then performs direct `readPair` calls (logged as `CB-WV n=4 after ...`) before
the final `CB-RP n=4 op=done ... bound=0` line and releases its maps.  Thus
`unbind=1` alone is not a no-later-MMIO claim; the source/log order and the
absence of any later RPM marker after `done` are the narrow XNU-local evidence.
It remains no proof of firmware/predecessor release or global ownership (see
`A540-GPU-A2B31-UEFI-MAP-AND-RPM-HANDOFF.md`).

The RX tail progressed `0/40 -> 40/48 -> 48/48` across actual polls; sample 3
observed the peer version/open requests plus `glink_ssr` (correctly treated as
`match=0`, not an RPM open), and sample 4 observed the peer OPEN_ACK.  All four
`CB-RG` pairs were `bind=1 unbind=1` with owner generation 1 and epochs
`2,4,6,8`; every VERSION/OPEN TX was `tx=3/pub=1/irqA=1/irqOk=1/mark=1`.
The `w1=18` isolation held: no `CB-WD`, `CB-WE`, `CB-WH`, `CB-WI`, `CB-WJ`,
`CB-WK`, `CB-WN`, `CB-WO`, `CB-WS`, `CB-WT`, `CB-WU` or `CB-WX` records were
present.  Fault scan was zero for panic, kernel trap, data abort, undefined
instruction, 900E and CUFSROOT failure; the UFS line reported Data store mode=2
(lba 19015354, blocks 10486081).  Post-run `fastboot devices` was empty and the
Apple USB COM device remained enumerated; no reset or further device command
was issued.

Compact evidence is tracked at
`tools/a540/evidence/20g81-a2b23-on-device.json`; the complete capture and
summary remain under
`img/ab-runs/gpu-a2b23-handshake-511901b2-20261228-1137/on-device-20261228-115843/`.

Stop immediately on any `bind=0`, unexpected `unbind=0`, `tx != 3`, `pub=0`,
`irqOk=0`, `mark=0`, `bad=1`, `ready=0` after the fourth sample, a bound
session at exit, a tail/value anomaly, a fault/panic, or any observed access
outside the ring/TOC/IRQ whitelist.  A temporary `fastboot boot` is RAM-only;
the rollback is to terminate that boot and return to the existing Android
system without flashing, erasing or changing Data.
