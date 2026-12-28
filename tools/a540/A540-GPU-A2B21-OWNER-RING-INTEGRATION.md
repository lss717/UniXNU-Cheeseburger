# GPU-A2b.21: one RPM ring boundary and W1/A2b.18-20 owner session

Status: offline implementation, host fake-MMIO replay, and build verification
only. No image was built or booted, no phone/Data/RPM hardware was touched, and
no GPU voltage, clock, reset, SMMU, firmware, Wi-Fi, or main-branch file was
changed.

## Main comparison and ownership inventory

The GPU branch was compared read-only with main `018ec864` and the GPU merge
base `91fe4920`. The complete W1 RPM block in main (`w1RpmIndices` through
`w1RpmVote`, before `w1MssClockOn`) is byte-for-byte identical to the merge
base: SHA-256 `cbabb8aca12e915fd5d45043f2f0efe1bd8d62230c18e90cf1235fefdd56817d`.
Main's newer changes to `NativeCheeseburgerInput.cpp` are MSS load-plan/auth
work outside that block. Therefore there is no main-side W1 conflict to merge;
this round changes only the GPU worktree and keeps the production handoff
disabled by default.

The old direct ring users inventoried before the extraction were:

- index-only readers: `w1RpmIndices`, `w1RpmDirectory`, `w1RpmReadToc`;
- read/frame scanners: `w1RpmScan`, `w1RpmOpenPoll`, `w1RpmRequestPoll`;
- TX writers: `w1RpmSendFrame`, `w1RpmTxAppend`;
- callers: `w1RpmVersion`, `w1RpmOpen`, `w1RpmRequest`, `w1RpmVote`,
  `w1RpmKvpRequest`, `w1MssClockEnable`, `w1MssProxyClockVotes`.

All of them now go through `CheeseburgerRpmRingCore.h` or
`CheeseburgerRpmOwnerSessionCore.h`. `NativeCheeseburgerInput.cpp` contains no
direct `readMmio(reg, r.tx/rx ...)`, `writeMmio(reg, r.tx/rx ...)`, or pair
read lambda for the RPM ring. The one static `w1RpmOwnerSession` is the only
ring reader/writer state used by the W1 open/request/vote probes; the version
probe uses the same ring boundary without opening a second session.

## Ring boundary contract

`RpmRingOps` supplies `read32`, `write32`, `barrier` and `notifyIrq` callbacks.
`CheeseburgerRpmRingCore.h` has no hardware address or MMIO include. Its
operations are:

- `readQueues()` verifies the PVT1 layout, reads index pairs twice, and returns
  pending bytes plus explicit changed/invalid status;
- `readFrameAt()` copies one complete frame into an owned buffer, including
  ring wrap, before any tail update; malformed, truncated, unsupported and
  over-272-byte frames fail closed;
- `appendTxFrame()` writes and verifies the complete frame, rechecks the TX
  head, publishes it once, and separates `Published`, `WriteVerifyFailed`,
  `PublishReadbackFailed` (publish state unknown), and `PublishedIrqFailed`;
- `commitRxTail()` verifies the expected prior tail, writes the next tail once,
  and reports `StaleTail` or `ReadbackFailed`; an unknown commit outcome is
  latched and the caller must stop rather than replay the frame.

The legacy W1 numeric result is preserved for the normal path (`0` not
published, `1` write verify failed, `2` head publication readback unknown, `3`
published+notified). A new `4` explicitly reports a published head whose IRQ
notification failed. Both `2` and `4` are stop/no-retry states because the
remote may already have observed the frame.

## Owner session and A2b.18-20 composition

`RpmOwnerSessionCore` composes the ring boundary with:

- A2b.18 `classifyRpmRxFrame`;
- A2b.19 `RpmOwnerDispatchTransport` with reassembly enabled;
- A2b.20 bounded reply reassembly.

`pollOne()` performs one complete transaction:

1. read stable queue indices and copy the whole RX frame locally;
2. classify it without advancing the RX tail;
3. if a complete reply or data chunk arrives while the one-slot mailbox is
   occupied, return `MailboxBusy` and leave the frame/tail untouched so the
   caller can drain the old reply and retry;
4. dispatch the frame. `SendVersionAck`/`SendOpenAck` are transmitted through
   the same ring boundary; the dispatcher is told the actual send result;
5. commit the RX tail exactly once only when the frame is safe to consume.
   Definite pre-publish ACK failure leaves the frame uncommitted and stops;
   a published/unknown ACK commits the frame once where appropriate and then
   stops; a tail readback failure returns `CommitUnknown` and stops without
   replaying it.

`OtherControl` and non-`rpm_requests` open requests observed on the shared
GLINK edge (the recorded log includes `glink_ssr`) are consumed once without
entering the RPM handshake state. Interleaved direct replies, malformed frames,
bad chunks, identity changes, and mailbox/ACK conflicts fail closed.

`productionTransport()` returns an invalid generation-scoped
`RpmTransportLease` by default and remains invalid until both a valid
production binding and an explicit `enableProduction(true)` / bind sequence
are supplied (A2b.22 adds unbind and generation guards). `NativeCheeseburgerInput.cpp`
never enables it, so this diagnostic integration does not create a production
RPM service or write path.

## Recorded log replay

`tests/macos/cheeseburger_rpm_owner_session_core.cpp` replays the scalar
sequence recorded in
`img/ab-runs/wifi-w-persist/com.txt` at lines 5022-5025, 5767-5778 and
6250-6258:

- initial TX `0/8`, then `tx=18/30 rx=40/40` after version/open exchange;
- `rx=40/48` for the local-open ACK;
- TX request at `tx=68/68`;
- final reply `cmd=9 p1=3 chunk=52 left=0`, with error text
  `resource does not exist`, ending at `rx=90/90`.

The COM log contains index/header/length metadata and error text, not complete
payload words. The test's exact payload words, including the error item bytes,
are therefore explicitly **synthetic reconstruction**; only the recorded
metadata is claimed as observed. The replay includes the observed unrelated
`glink_ssr` open request and the 52-byte error reply, and asserts the same
tail/head progression.

## Active/Sleep `rwmx` baseline audit

No authoritative this-boot Active/Sleep `rwmx` baseline source was found in
the existing mainline/protocol paths:

- `rpm_vreg_get_voltage()` in pinned LineageOS
  `drivers/regulator/rpm-smd-regulator.c:839-848` returns the local
  `reg->req.param[voltage_index]` cache plus offset, not an RPM aggregate
  readback;
- `msm_rpm_smd_read_data_noirq()`/`msm_rpm_wait_for_ack_noirq()` in pinned
  `drivers/soc/qcom/rpm-smd.c:1587-1603,1627-1675` read ACK msg/err fields
  only; the request protocol has no resource-state query response.
- historical W1 384 ACKs, a prior boot's value, the local cache and voltage
  observations are therefore not baseline evidence.

As a result, a new owner must obtain the baseline from a source that actually
observed/owns every request contributing to the aggregate, or from a firmware
handoff that exposes the current aggregate. Neither is proven in the current
mainline W1 path. The baseline remains explicitly unknown; no 384 or other
historical number may be promoted to it.

## Host and delivery checks

The A2b.21 host tests cover wrap-safe whole-frame copy, TX head/IRQ/publish
anomalies, RX tail commit uncertainty, log replay (with synthetic payload
marking), mailbox backpressure, stale-then-valid replies, fragmented replies,
ACK failures, stopped sessions with no retry, and the single opt-in production
transport path using the same ring boundary. Existing A2b.18/A2b.19/A2b.20
core tests and W1 regression checks remain in the suite. No device command was
run and no image was produced.