# GPU-A2b.18: strict RPM RX frame dispatch core

Status: offline implementation and host regression only. This adds a pure
classification core for the mainline W1/RPM unique-transport design. It is not
wired into `NativeCheeseburgerInput.cpp`, does not map RPM RAM, does not own the
RX tail or RPM IRQ, and does not create a reader or transport.

## Contract

`CheeseburgerRpmRxDispatchCore.h` accepts one complete raw frame from the single
mainline owner and returns a classified `RpmRxFrame`.

Validated classes:

- `cmd=0` / `cmd=1` version request / version ACK: exact 8-byte frame, version 1;
- `cmd=2` open request: exact `rpm_requests` name length 12/13 and bytes;
- `cmd=4` open ACK: local open id 1;
- `cmd=9/12` data: bounded frame shape; `cmd=12` or `left>0` is always
  `DataChunk`, never success;
- `cmd=9`, `left==0`: word-aligned final chunk; the inner payload must pass the
  strict `parseRpmReply` parser. Only then is it `CompleteReply`, and the parsed
  `RpmReply` (including any remote `err` item) is exposed to the owner;
- supported but unrelated control commands are `OtherControl`, never replies.

Malformed/truncated/overlong frames, wrong versions, mismatched open names/IDs,
invalid chunks and malformed inner replies are rejected with an explicit
`RpmRxReject` and never become `CompleteReply`.

## Ownership and safety boundary

The core is side-effect-free: it does not advance `tail/head`, ACK an IRQ, write
TX FIFO/head, or map `0x778000`. The mainline owner remains the only code allowed
to commit an RX tail after consuming a validated frame. It must not deliver
`DataChunk`, `OtherControl` or rejected frames to `MxVoteManager`; only the inner
payload of a `CompleteReply` may reach the transport receive path, where the
existing strict `MxVoteManager` reply correlation still applies.

This closes the executable part of the RX-dispatch design without changing
Wi-Fi, main or the current GPU protections. The next integration step remains
mainline-only: put the one RpmTransport adapter around the existing ring/IRQ
owner, call this classifier before tail commit, and hand the one channel to
`SharedRpmOwner` / `MxVoteManager` after authoritative baseline capture.
