# GPU-A2b.24: RPM generation handoff safety and isolated handshake-only production gate

Status: offline implementation and host regression only.  No image was built
and no device was touched.  This round does not send a resource request, an
RPM vote, a voltage/clock request, or any real ring MMIO.

## Generation handoff repair

A2b.23 left `RpmOwnerDispatchTransport` protocol state alive across
`enableProduction(false)` / `enableProduction(true)`.  The old generation's
`open_ready`, mailbox reply, chunk reassembly and ACK flags could therefore be
observed by a new generation after `bindProduction()`.

The session now separates:

- **temporary remap**: `unbind()` then a same-role `bind()`/`bindProduction()`
  keeps the owner generation and protocol state, advances only the binding
  epoch, and invalidates old transport leases;
- **true generation change**: `enableProduction(false)`/`(true)` or
  `resetForNewOwner()` is allowed only after a clean handoff assessment.

The assessment is conservative.  It rejects and latches a fault when any of
the following is present at the last live observation:

- a queued mailbox reply (`ReplyPending`);
- a partial reply reassembly (`ReassemblyActive`);
- an unresolved submitted request (`submitted_requests != replies_consumed`);
- a quarantined dispatcher or another existing fault;
- an unknown TX publish (`publish_unknown`) or IRQ failure;
- a queue snapshot missing, invalid/unstable, or queue non-empty.

`unbind()` captures the ring queue state while the injected mapping is still
live.  A dirty handoff is refused, the current generation is unchanged, and
the fault remains latched; it is not cleared by `dispatch_.reset()`.  A clean
true generation change resets protocol state, drops old ACKs, invalidates old
leases, and requires a fresh local VERSION/OPEN exchange.  The same-applied
reset path is used only after this check passes.

Incoming protocol ACKs are also generation-safe in the pure dispatch core:
`VersionAck` requires the current generation to have marked its own VERSION
request sent, and `OpenAck` requires the current generation to have sent its
local OPEN.  This prevents a stale pre-handshake ACK from initialising a new
owner.  The wire protocol has no generation tag, so an ACK arriving after the
new local OPEN is indistinguishable from a fresh ACK; that residual protocol
ambiguity remains documented and is not hidden by this test.

## Handshake-only production role

`RpmSessionRole::ProductionHandshake` reuses the same bound RX/TX engine and
`RpmOwnerSessionCore::pollOne()`/`sendFrame()` completion path as the normal
production role, but the session enforces the restriction below the caller:

- `productionTransport()` and `leaseSubmit()` return no lease/invalid for this
  role; `resourceSubmitEnabled()` is false;
- `rawSubmit()` also refuses resource submits;
- `handshakeControlFrameAllowed()` in `sendFrame()` accepts only canonical VERSION (cmd 0), VERSION_ACK (cmd 1),
  exact OPEN (`rpm_requests`, 13-byte name, cmd 2), and OPEN_ACK (cmd 4 with a
  nonzero peer rcid); a resource/MX frame is rejected before `appendTxFrame()`;
- `pollOne()` accepts only VERSION/OPEN/ACK control frames in this role.  The
  known non-RPM `glink_ssr` OPEN mismatch remains an explicitly ignored control
  frame; inbound data chunks/replies are rejected and the session is faulted.

`enableProduction(true)` cannot upgrade a handshake-only role, and
`enableProductionHandshakeOnly(true)` cannot downgrade a full production role.
This makes the lack of resource-vote permission a transport/session property,
not merely a caller convention.

## Native gate

The independent A2b.24 boot gate is default-off and is evaluated by
`evaluateA2b24Gate()` in `NativeCheeseburgerInput.cpp` using the pure
`CheeseburgerGpuA2B24Core.h` decision table.  It becomes eligible only when
`cb-gpu-a2b24=1`, an explicit `w1=0` is present, and none of the known sibling
probe arguments (`cb-gpu-a1`, `a2a*`, `a2b*`, `a2b14`) is present.  Presence of
`cb-gpu-a2b24` suppresses every old probe family as well as the W1 path, so a
bad A2b.24 argument cannot accidentally run a different probe.

There is currently no proof that the AP is the sole RPM ring reader/writer and
no authoritative owner-handoff source.  Native therefore passes
`global_access_proven=false` unconditionally, making the gate end at
`global-access-unproven` with `reads=0 writes=0`.  The gate has no
`IODeviceMemory`/`readMmio`/`writeMmio` path; the combined handshake-only role
is verified only through fake-MMIO host tests.  No production binding is
enabled and no A2b.24 image is justified by this work.

## A2b.23 real-log timing cross-check

The accepted A2b.23 real capture showed sample 3 had `ready=0` because its
peer OPEN_ACK was not observed, while both peer ACKs were present and the RX
tail reached `48/48` only at sample 4:

```text
CB-RP n=3 op=poll ... bad=0 peerVerAck=1 localVerAck=1 peerOpenReq=1 peerOpenAck=0 gen=1 ep=3
CB-RP n=3 op=open tx=3 pub=1 irqA=1 irqOk=1 mark=1
CB-RP n=3 op=done ready=0 ... rxTail=40/48 bound=0 gen=1 ep=6
CB-RP n=4 op=poll ... bad=0 peerVerAck=1 peerOpenAck=1 gen=1 ep=7
CB-RP n=4 op=done ready=1 ... rxTail=48/48 bound=0 gen=1 ep=8
```

`samples 3 -> 4` is therefore a wait for the peer ACK, not a hidden retry or
premature success.  The `glink_ssr` control frame was classified as
`match=0` and did not poison the handshake.  The same sequence is the reference
for the handshake-only simulation; the simulation additionally proves that
neither a resource frame nor an inbound reply can be accepted even after
`ready=1`.

## Mainline comparison

Main at `d33894d1` still exposes the old raw W1 path with `w1` accepted through
`36`, including the `probe == 36` preflight, and does not carry the GPU branch's
RPM owner/session/handshake-only cores.  It was read but not merged or modified.
The GPU branch continues to keep its A2b14 mutual-exclusion guard; any later
merge must preserve the main 35/36 paths, the A2b14 gate, and the new A2b.24
`w1=0` isolation rules.

## Tests and admission conclusion

Host coverage adds: temporary-remap preservation; clean generation clearing;
unresolved request, queue-nonempty, pending mailbox, partial reassembly, and
unknown-publish rejection with retained fault; stale VERSION_ACK and OPEN_ACK
rejection; handshake-only complete VERSION/OPEN/ACK flow; low-level resource
frame rejection with zero ring writes; and the default-off/mutually-exclusive
A2b.24 gate table.

Validation on GPU commit `f2df3e96`: Windows `tests/a540` passed **309/309**,
`tests/build/test_cheeseburger*.py` passed **110/110**, and the Zig
`-Wall -Wextra -Werror` host binaries for the session, dispatch, reassembly,
ring and RX classifier all ran PASS.  Mac GPU worktree
`/Users/lss/ios16/UniXNU-gpu` passed `tests/a540` **309 OK** (6 external-input
skips), build tests **110 OK** (3 platform skips), and
`scripts/build-cheeseburger-input.py` completed the arm64 Native `-Werror`
object audit plus all 29 host cores (archive SHA-256
`f0221f671af293d27dd12dc24da8e752384473bd54944089c339191390e22f81`).

No new on-device admission is granted by this document.  The next real-device
experiment still requires an independently audited single RPM owner/transport
and baseline handoff; without it the only safe action remains offline fake
MMIO binding and simulation.
