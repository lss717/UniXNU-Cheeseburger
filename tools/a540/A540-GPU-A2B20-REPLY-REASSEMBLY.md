# GPU-A2b.20: bounded RPM reply chunk reassembly

Status: offline implementation and host regression only. This adds a pure,
bounded owner-side reassembler for GLINK `TX_DATA_CMD` / `TX_DATA_CONT_CMD`
reply chunks and an explicit opt-in path in `RpmOwnerDispatchTransport`. It is
still not wired into `NativeCheeseburgerInput.cpp`, performs no MMIO/IRQ/ring
access, commits no RX tail, creates no reader, and does not transmit data.

## Wire semantics

The pinned LineageOS `9932c9e3` local `glink_smem_native_xprt.c` SHA-256 is
`2b979ca9db4e61a4d126fecb7f2c2b2cffc5773b960f5facadc72c0e3782d70c`.
The source is the authoritative local reference:

- `glink_smem_native_xprt.c:1931-2023` (`tx_data`) writes an 8-byte command
  header (`id`, `lcid`, `riid`), followed by `size` and `size_left` words and
  the fragment bytes padded to 8 bytes. `TX_DATA_CMD` (cmd 9) starts a
  transfer; `TX_DATA_CONT_CMD` (cmd 12) continues or ends it. The first
  fragment has `size_left = total_size - size`, and every continuation has
  `size_left = previous_left - size`.
- `glink_smem_native_xprt.c:679-771` (`process_rx_data`) obtains the same
  intent, appends each fragment, and marks the packet complete only when
  `size_remaining == 0`.

Accordingly, for one transfer:

- the first chunk must be `cmd=9`, `chunk != 0`, and has
  `total_bytes = chunk + left`;
- every continuation must be `cmd=12` with the same `(rcid, intent_id)` and
  must satisfy `chunk <= previous_left` and
  `left == previous_left - chunk`;
- `total_bytes` is known at the first chunk and must never exceed 256 bytes
  (64 words), the same single-slot reply limit used by A2b.19;
- the total must be word-aligned and at least 8 bytes;
- the final reassembled bytes are packed little-endian into 32-bit words and
  must pass the existing strict `parseRpmReply` unchanged.

`CheeseburgerRpmReplyReassemblyCore.h` implements this contract without
hardware access. Non-data frames return `NotData` and leave the reassembler
untouched. Any malformed sequence (`cmd=12` without a start, a second `cmd=9`,
identity change, zero chunk, size mismatch, overflow, final malformed reply)
latches quarantine so the owner cannot turn a partial transfer into a reply.

## Owner transport integration

`RpmOwnerDispatchTransport` keeps the A2b.19 behaviour as its default
(`enable_reassembly=false`). Constructing it with
`enable_reassembly=true` adds the following owner-side behaviour:

- `DataChunk` frames are accepted only after `openReady()`; the reassembler is
  bound to the already negotiated remote channel id;
- an intermediate chunk returns `ChunkAccepted`, never `ReplyQueued`;
- while a transfer is active, `submit()` is refused (no second raw request is
  issued);
- a final complete reassembly is queued through the same single 64-word mailbox
  as a direct complete reply; if that mailbox is already occupied it returns
  `DroppedPendingReply` and does not overwrite the earlier reply;
- a direct `CompleteReply` interleaved while a reassembly is active is a
  protocol conflict and quarantines the transport; with reassembly enabled, a
  single-frame reply must also carry the negotiated remote channel id.

Only the single mainline owner may call `ingestRawFrame()` and only after it
has validated the frame and decided whether to commit its RX tail. This code
does not commit tails, ACKs, or IRQs and never creates a second reader.

## Host regression coverage

`tests/macos/cheeseburger_rpm_reply_reassembly_core.cpp` covers:

- non-data pass-through without changing reassembler state;
- valid word-unaligned three-fragment replies, exact 20-byte and 32-byte
  error replies, an accepted 256-byte/64-word boundary, strict inner parsing, and reuse after completion;
- continuation without start, second start, rcid/intent identity mismatch,
  zero chunk, 257-byte overflow, unaligned total, undersized/overlong sizes,
  invalid raw bounds, malformed final reply, quarantine latch, and all rejection
  reasons;
- the opt-in owner dispatcher with `SharedRpmOwner` and `MxVoteManager`:
  multi-chunk reply -> `Acked`, direct reply after reassembly -> `Acked`, and a
  blocked raw submission while reassembly is active;
- data before open, bad continuation, interleaved direct reply, wrong direct rcid, pending-mailbox
  drop/no-overwrite, and default A2b.19 compatibility mode.

## Remaining blockers

- The real mainline owner still must feed complete raw frames and commit its own
  RX tail only after `ingestRawFrame()` succeeds, and must supply the actual
  ACK send results. No mainline integration or device traffic was performed.
- The owner still needs authoritative global single-reader/writer evidence,
  quiescent queue proof, and the Active/Sleep `rwmx` baseline capture before
  any real MX request is allowed.
- A2b.20 is an offline protocol boundary only; it is not evidence that an on-
  device RPM reply or GPU vote was observed.