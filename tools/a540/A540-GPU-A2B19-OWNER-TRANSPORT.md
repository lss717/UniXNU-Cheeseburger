# GPU-A2b.19: owner-side RPM dispatch transport core

Status: offline implementation and host regression only. This adds one pure
`RpmTransport` facade around the A2b.18 RX classifier for the mainline
W1/RPM unique-transport design. It is not wired into
`NativeCheeseburgerInput.cpp`, does not map RPM RAM or MMIO, does not touch a
ring tail/head, does not acknowledge an IRQ, and does not create a reader.

## Why this layer exists

A2b.18 classifies one complete raw RX frame. A2b.19 closes the next executable
boundary without inventing a second RPM driver: the single existing mainline
owner supplies complete raw frames to `ingestRawFrame()`, and the MX vote
manager consumes only strict complete replies through the ordinary
`RpmTransport` submit/receive interface. The mainline owner remains the only
code that owns TX/RX ring indices, tail commits, IRQ acknowledgement and the
actual raw transmit path.

The core is deliberately not a transport implementation. `submit()` delegates
only to an injected `RpmRawSubmitFn` and never writes hardware by itself.

## Handshake and open gate

`RpmOwnerDispatchTransport` records owner-side handshake progress explicitly:

- `markVersionRequestSent()` records that the local owner sent version request;
- `markVersionAckSent(true|false)` records the result of transmitting the
  version ACK after a peer version request;
- `markOpenAckSent(true|false)` records the result of transmitting the open ACK;
- `markLocalOpenSent()` records that the local open request was sent.

The owner must call the ACK mark functions only after the raw owner actually
enqueued or sent the frame. The dispatcher itself never transmits an ACK. A
false ACK result latches quarantine. A peer open request with remote id zero,
or a later conflicting remote open id, also latches quarantine. `openReady()`
becomes true only after all required handshake evidence is present; no raw
submit callback is reachable before that point.

A valid complete reply arriving before `openReady()` is classified as
`ReplyBeforeOpen` and is never queued for the MX manager.

## Submit and receive contract

`submit()` accepts only the exact 14-word `rwmx` request layout produced by
`MxVoteManager` (header, magic, message id, set, resource id, key and value are
validated) and invokes the single injected raw owner callback only when all of
the following hold:

- `openReady()` is true;
- the dispatcher is not quarantined;
- no complete reply is already pending;
- the callback pointer is non-null.

A callback failure is returned as failure and is not retried by this core. The
existing `MxVoteManager` then enters its existing unknown state; no blind retry
or second write is introduced.

`receive()` exposes only an owner-ingested `CompleteReply` payload. The
dispatcher uses one bounded 64-word mailbox. If the caller's capacity is too
small, the call returns `TransportError`; the pending reply is retained rather
than truncated. A second complete reply while one is pending yields
`DroppedPendingReply` and cannot overwrite the first.

`DataChunk`, `cmd=12`, non-final `left != 0` chunks and `OtherControl` frames
never become replies in the A2b.19 compatibility default
(`enable_reassembly=false`). This core deliberately does not implement
multi-chunk reassembly in that mode: a non-final chunk is reported as
`ChunkNotDelivered`. A2b.20 adds an explicit opt-in bounded reassembly path;
without it the mainline owner must not present partial bytes as a complete
strict inner reply. Rejected or malformed frames latch quarantine.

## Integration boundary (mainline-only)

The intended production integration remains entirely in the mainline owner:

1. the existing single W1/RPM owner supplies one complete raw frame to
   `ingestRawFrame()` before committing the RX tail;
2. the owner transmits handshake ACK frames through its own raw path and then
   reports the real result with the `mark...AckSent()` calls;
3. the owner never exposes its raw transport to another client; one
   `RpmSingleReaderChannel` is handed to `SharedRpmOwner` only after the global
   owner evidence and authoritative baseline are available;
4. `MxVoteManager` receives that single channel and uses only this facade for
   `rwmx` id 0 requests.

This commit does not wire any of that into `NativeCheeseburgerInput.cpp` and
does not change Wi-Fi, the main branch, PMIC/SPMI, RPM voting, or GPU power.

## Host regression coverage

`tests/macos/cheeseburger_rpm_owner_dispatch_core.cpp` covers:

- rejection of submission before handshake, and successful handshake/open gate;
- exact `rwmx`/`vlvl`/`swen` request words through the injected raw callback,
  plus foreign-resource, bad-value and short-frame rejection;
- pending-reply blocking, no-overwrite behavior, undersized receive retention,
  and null receive arguments;
- replies before open, non-final/continuation chunks, unrelated controls, and
  malformed-frame quarantine;
- zero and conflicting remote open ids, malformed inner replies, and failed ACK
  transmission;
- the fixed 64-word reply capacity boundary with a syntactically valid 65-word
  payload rejected rather than truncated;
- end-to-end `SharedRpmOwner` -> one `RpmSingleReaderChannel` ->
  `MxVoteManager` apply/ack/withdraw/ack flow, followed by the
  `384` baseline plus `128` GPU demand zero-write no-change case;
- W1 quarantine, unopened-transport rejection with zero raw writes, and raw
  callback failure without an accepted write.

## Remaining blockers

- The actual mainline owner still must supply complete frames and the real ACK
  send results. No mainline integration or on-device RPM traffic was performed.
- Multi-chunk reply reassembly is intentionally not implemented here; a
  production implementation needs a bounded owner-side reassembler before the
  strict complete-reply path can cover large replies.
- Global single-reader/owner evidence and the authoritative boot baseline remain
  unverified on hardware. A local `SharedRpmOwner` object is not proof of global
  exclusivity.
- No hardware write, hardware read, image build, or device test is part of this
  step; A2b.19 is an offline executable boundary only.