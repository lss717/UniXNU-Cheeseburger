# Cheeseburger Bluetooth B0/B1/B2 host core

This directory is an offline host-test core for the WCN3990 Bluetooth path. It
is not registered as a device component and does not run on the phone.

The fixed references are:

- LineageOS 18.1 `9932c9e3` `drivers/bluetooth/bluetooth-power.c`,
  `drivers/pinctrl/qcom/pinctrl-msm8998.c` and `pinctrl-msm.c` for the vendor
  power order, TLMM tile/bit layout and register side effects;
- Linux v6.12 `arch/arm64/boot/dts/qcom/msm8998.dtsi`,
  `msm8998-oneplus-common.dtsi` and `drivers/tty/serial/msm_serial.c` for the
  same BLSP1 UART3/WCN3990 binding and the packed-PIO contrast;
- U-Boot `ece349ade297` `drivers/serial/serial_msm.c` for same-compatible
  single-character TX/RX register semantics;
- the offline BTFM 200908/201203 containers (`CRBTFW*.TLV` / `CRNV*.BIN`) for
  product/rom_build/patch_version values and file names;
- mainline `drivers/bluetooth/btqca.c` / `hci_qca.c` (local reference copies in
  `img/b0-bt-analysis/`) for the WCN3990 vendor version event and
  `qca_btsoc_version`/`qca_uart_setup()` mapping.

The files are intentionally split:

- `uartdm_backend.h` is the UARTDM abstraction. It exposes CTS, bounded write,
  flow-control enable/disable and TX flush. B4 may bind a real UARTDM driver to
  it; B1 uses a fake backend and never touches BLSP1 UART3/BAM.  The CTS
  callback is tri-state by contract: exactly `1` means asserted and permits a
  write, `0` is blocked, `2` is disconnected, and negative or any other value is
  an error (never truthy permission); `uartdm_cts_state()` exposes all states and
  the boolean `uartdm_cts_asserted()` returns true only for exact asserted.
  `uartdm_write()` accepts short `OK` writes (`1..size`), allows
  `WOULD_BLOCK` to report an already-accepted partial count (`0..size`), and
  preserves an honest partial count on `DISCONNECTED`/`ERR_IO`; `written > size`,
  `OK` with zero progress, or an unknown result becomes `ERR_IO`.  The standard
  and QCA version pollers apply `written` before classifying a partial
  `WOULD_BLOCK` (so accepted bytes are never replayed), check the CTS/response
  deadline before CTS/write, fail closed on partial-then-disconnect/deadline and
  therefore issue no response evidence; IBS treats a one-byte `WOULD_BLOCK` that
  already reports `written=1` as sent and only `written=0` as pending.
- `hci_h4.h` is the bounded H4 framer. It handles command, ACL, SCO, event and
  ISO headers, splits and coalescing. An oversized frame latches an error until
  reset, preventing accidental resynchronization inside bad payload.
- `hci_version.h` reads standard HCI Read Local Version (`0x1001`) and matches
  Command Complete `0x0e` by opcode. It records asynchronous events and wrong
  opcodes without completing the request, enforces CTS/response timeouts and
  rejects a stale callback generation after reconnect. Its
  `hci_version_request_rx_consumed()` path checks the response deadline before
  feeding any byte, stops exactly at the completing frame's last byte, and
  reports the exact consumed prefix so a trailing complete/partial frame stays
  available to the normal H4 receiver. The legacy no-count wrapper fails closed
  if it would discard a suffix. This alone cannot pick a QCA patch.
- `hci_qca_version.h` sends the WCN3990 vendor EDL version request
  (`0xFC00/0x19`, H4 `01 00 fc 01 19`) and parses the vendor event `0xFF`
  (`cresp=0x00`, `rtype=0x02`, 14-byte parameter block): le32 product_id,
  le16 patch_ver, le16 rom_ver, le32 soc_id. It derives the WCN3990 firmware
  suffix with the mainline formula
  `((rom_ver & 0x0f00) >> 4) | (rom_ver & 0x0f)` (`0x0201 -> 21`) and
  selects from an explicit `qca_bt_firmware_binding` table. Unknown, zeroed,
  ambiguous or misnamed entries are rejected; there is no "largest suffix"
  fallback. PVT1 policy now requires exact product `0x0000000a`, SoC
  `0x40010214`, ROM `0x0201`, a fresh pre-download patch `0x0001`, TLV target
  patch `0x0002`, exact `crbtfw21.tlv`/`crnv21.bin` sizes and SHA-256 values,
  and the observed `crnv21.b00` ENOENT fallback result before B5 download is
  authorized. A post-download result without a fresh H4 readback is explicitly
  `UNREAD`; an already-updated patch or unknown patch never authorizes another
  download. It can also parse a patch TLV header and cross-check product_id,
  rom_build and patch_version against the selected binding.
  `qca_authorize_patch_download()` no longer accepts a caller-supplied fresh
  boolean.  The session owns a unique request serial per started request plus
  the evidence issue/consume and download-boundary state; `qca_version_evidence`
  stores that serial/epoch (no request pointer), so reusing or memsetting a
  request object cannot revive an old token.  Only a COMPLETE H4 response from
  the active request can issue a token; reset, rebind/generation change,
  release, request failure/timeout/disconnect and successful authorization
  each invalidate it.  A successful authorization advances the download
  boundary; `qca_classify_post_download()` returns UNREAD before any download
  boundary and requires a fresh token from a request started after that
  boundary, so a pre-download response, cached snapshot or consumed token can
  never be used as post-download readback.
  B4 RX-boundary hardening: `qca_version_request_poll()` checks CTS deadline
  before reading CTS or writing, `qca_version_request_rx_consumed()` checks the
  response deadline before feeding any byte, and the deadline helper is safe
  across one uint32 wrap. The consumed out-parameter reports the exact prefix
  of a callback batch used by this probe; a matching event stops at its last
  byte and leaves following complete/partial H4 frames for the real receiver.
  The legacy no-count wrapper fails closed if it would discard a suffix.
  Because the WCN3990 version response carries no request id, a session-bound
  request establishes only one attributable RX window per generation; a second
  request in the same generation is refused with
  `QCA_VERSION_ERR_UNATTRIBUTED_RX` before TX unless a new controller/owner
  generation is rebound. A transport `UARTDM_DISCONNECTED` result invalidates
  the request generation as a normal disconnect. The actual XNU UART RX
  provider and receive-window implementation are not yet present in this tree;
  offline tests use fixed protocol vectors and explicitly simulated callbacks.
- `bt_b4_uartdm_status.h` is the bounded, default-off B4 UARTDM v1.4
  read-only provider for PVT1 BLSP1 UART3 (`0x0c171000`, 0x200 core window).
  It uses only the seven offsets proven by `msm_serial_hs_hwreg.h`'s v1.4
  `msm_hs_regs`: MR1 0x00, MR2 0x04, DMEN 0x3c, TXFS 0x4c, RXFS 0x50,
  SR 0xa4, ISR 0xb4.  TXFS/RXFS are marked read-only; the other five are
  plain reads used by msm_serial_hs.  It never exposes RF 0x140 (read pops
  FIFO), TF 0x100, CR/CSR/IMR/MISR, BCR, GPIO, power or BAM registers, and
  has no write callback.  SR decodes RXRDY bit0, TXRDY bit2, TXEMT bit3,
  overrun bit4, parity/frame bit5 and break bit6; ISR bit6 is current CTS.
  The driver's "CTS Disabled"/"Peer is Busy" logs and active-low CTS_N make
  bit6=1 blocked and bit6=0 clear-to-send, but only when pinmux, power and
  loopback state are independently known.  DMEN bits0/1 are legacy DM,
  bits2/3 are BAM, and bits4/5 are TX/RX single-character (SC) mode.  RXFS
  bits7..9 are the packed-PIO count and are never reliable in SC or BAM modes.
  Reads require the B3b verified clock-window gate; Native exposes them only
  through the default-off `cb-bt-b4-status=1` selection inside that window.
  Current pinmux/power/PIO configuration are not proven, so CTS, external RX
  data and PIO usability remain UNKNOWN even if raw bits are non-zero.
  **PIO boundary (B4 assessment, revised):** the same BLSP1 UART3 at
  `0x0c171000` appears in Linux v6.12 `msm8998.dtsi` as
  `qcom,msm-uartdm-v1.4`, and `msm8998-oneplus-common.dtsi` binds that node to
  WCN3990 (cheeseburger includes the common DTS).  Different compatible labels
  therefore do not prove a different IP.  U-Boot `serial_msm.c` matches that
  same compatible and uses the v1.4 map here (`SR 0xa4`, `CR 0xa8`, `TF 0x100`,
  `RF 0x140`), sets DMEN bits4/5 for SC TX/RX, and transfers one byte at a
  time through TF/RF.  That is useful same-IP reference evidence, not a PVT1
  Bluetooth transfer or pin/power/owner proof.  By contrast, Linux v6.12
  `msm_serial.c` defines the SC bits but does not use them in its console/poll
  code; those paths are packed PIO using `NCF_TX`, `DMRX`, `RX_TOTAL_SNAP` and
  `RXFS` (and its TF/RF constants are still `0x70`).  SC and packed PIO rules
  must not be mixed.  The decoder now reports `tx_sc_enabled`, `rx_sc_enabled`,
  `sc_path_indicated`, `dmen_mode_conflict` and `dmen_unknown_bits`.  SC values
  never make `pio_fields_reliable` or `pio_usable` true; mixed legacy-DM/BAM/SC
  bits are conflicts, and any unknown DMEN bit blocks packed-PIO inference.
  Only all known mode bits zero is a packed-PIO candidate, gated by the explicit
  pin/power/PIO-configuration evidence.  The three layers remain separate:
  same-IP reference is supported; PVT1 runtime configuration still comes from
  the `qcom,msm-hsuart-v14` DTB and is unverified for SC/PIO; XNU has no UART
  owner/provider.  No SC enable, transfer codec/provider or hardware access was
  added.  BAM/SPS remains the current driver's demonstrated path, and PIO/SC
  use still requires a same-boot pinmux, power, ownership and configuration
  proof.
- `bt_rpm_submit_gate.h` is the thin BT submission boundary.  BT stages a
  request carrying request_id/session/generation/flush_epoch and never maps or
  writes an RPM ring.  Only a still-private STAGED request may be canceled;
  commit moves through COMMITTING first so re-entrant cancel/commit loses, and
  PUBLISHED, BUFFERED_SLEEP, FAILED, UNCERTAIN and STALE are not cancelable.
  The host test backend verifies these transitions without any real RPM I/O.
- `hci_ibs.h` models QCA in-band-sleep `WAKE_IND(0xfd)`, `WAKE_ACK(0xfc)` and
  `SLEEP_IND(0xfe)` as raw bytes outside H4. Missing wake ACK retransmits at a
  fixed interval and fails after a bounded retry count (a host safety limit, not
  a vendor timeout claim).
- `wcn_bt_power.h` models a shared WCN power vote and a reverse-order resource
  release stack. It makes no regulator or RPM calls. The gate distinguishes
  definite failure from an unknown (timeout/lost-ACK) outcome; the last holder
  is cleared only after `set_power(0)` succeeds, and UNKNOWN states refuse new
  holders. An UNKNOWN state is not permission to send another off request:
  `wcn_power_recover_off()` and UNKNOWN-state release retries return
  `WCN_POWER_ERR_UNKNOWN_RECOVERY` unless the board has proven exclusive
  ownership and called `wcn_power_gate_allow_off_recovery(gate, 1)`. Shared
  rails (PM8998 S3/S5/L7/L17/L25/BOB) keep the default 0 and need an
  independent state readback instead. The resource stack keeps a
  failed/unknown item and its still-held dependency component (it never clears
  `acquired` on a failed release), keeps releasing independent components in
  reverse order, refuses new acquisitions until a retry drains everything, and
  reports released/failed/unknown/held/skipped masks.
  B3e replaces the field-callback sketch with a transaction-level host model for
  the seven resources named by the PVT1 `/vendor/bt_wcn3990` node: PM8998
  S3/S5 (`smpa` 3/5, SMPS), L7/L17/L25 (`ldoa` 7/17/25, LDO), BOB pin 1
  (`bobb` 1, type 4) and `RF_CLK2_PIN` (`clka` 5, clock-buffer pin control,
  **not** a regulator or TLMM pinmux). `submit()` is the only transport
  boundary. It receives a bounded transaction carrying owner session,
  generation, monotonic request id, resource type/id, active/sleep context,
  ACK requirement and ordered KVPs. It is a host callback only; no MMIO/RPM
  path is implemented here.
  The model follows the fixed Lineage `bluetooth-power.c` order
  (voltage -> load -> enable; reverse disable -> voltage -> load), while
  reproducing `rpm-smd-regulator.c` modified/valid filtering. A cold disabled
  rail defers voltage/load in the child request and merges them into the
  enable batch; after a valid enable has existed, voltage/load setters can send
  separate immediate transactions before enable. KVP order follows the RPM
  enum (`swen, uv, ma, ssmd/lsmd`; BOB `swen, bobm, pcv1`). The BOB
  `init-bob-mode=2` dirty field is carried by the explicit
  `startup_pending_mask`; S5's already-sent `pcmd=8` default is metadata and is
  never rewritten. Enable/voltage/current increases or first-valid fields
  require ACK; valid decreases are queued no-ACK; mode changes require ACK.
  `RF_CLK2_PIN` is separate: the active vote is an immediate one-KVP ACKed
  message. The sleep vote enters rpm-smd's `(resource_type,resource_id)` sleep
  buffer, is coalesced and flushed only at power-collapse entry; `wait_for_ack(1)`
  returns success without a per-transaction ACK. No model transaction may claim
  an ACK for that buffered sleep path. `msm_rpm_smd_buffer_request()` can also
  fall back to a direct send on allocation/oversize failure, and has no API to
  remove one owner's KVP from the merged sleep buffer; `msm_rpm_flush_requests()`
  does not retain a per-request completion result and does not take the buffer
  update lock. Therefore this model has no "cancelable local staged" state:
  `BUFFERED_SLEEP` remains submitted-but-unconfirmed, and the board's
  `sleep-disabled=1` setting is only an `IOPMrootDomain` system-sleep veto, not
  proof that a future RPM owner did not flush. Cancellation is deferred until a
  single real owner exposes an atomic pre-transport staging epoch/cancel API.
  Baseline installation requires matching nonzero owner session/generation and
  `OwnerBoot` or `OwnerReconciled`; Android snapshots are rejected. Sleep state
  is explicit: `INHERITS_ACTIVE` (no independent sleep request yet),
  `EXPLICIT` (previously submitted, with its own valid mask), or `UNKNOWN`
  (refused). The persisted child/sleep dirty masks retain the vendor behavior
  where the first divergence sends a sleep value even when it equals the prior
  numeric cache, and a later change re-sends sleep after it has been explicit.
  BT acquire/release changes only BT's consumer slot, preserves other consumers,
  retries only definite partial cleanup, and pins unknown/timeout/stale/duplicate
  ACK state against further writes. Reentrant calls during submit return busy.
  No S4 resource exists in the model.
  B3f tightens the no-ACK completion boundary: `valid_mask/current` remain the
  vendor local request cache for de-duplication, while `confirmed_mask` only
  records ACKed or explicitly observed cells and `unconfirmed_mask` records
  locally queued no-ACK cells. A release that still has no-ACK cells returns
  `WCN_BT_B3E_ERR_UNCONFIRMED`; acquire/reconcile stay blocked until each such
  cell is independently confirmed for the same owner session/generation with
  `wcn_bt_power_b3e_confirm_cell()`. Confirmation is accepted only for a
  currently pending cell, from an explicit owner runtime readback source, with
  an observation sequence not earlier than that cell's latest accepted request
  id; local-cache, stale same-value, duplicate/non-pending and cross-generation
  observations are rejected. An ACK from another resource or a later clock ACK
  cannot clear regulator cells. Baseline valid values are cache-only until
  confirmed. `wcn_bt_power_b3e_set_force_ack_policy(1)` records a host
  diagnostic policy that promotes all immediate active transactions, including
  valid decreases/withdrawals, to exact ACK waits without editing DT; buffered
  sleep transactions remain `force_ack=0` and unconfirmed.
- `scripts/cheeseburger_bt_b3f_init_audit.py` is the offline B3f first-request
  audit. It parses the compiled PVT1 DTB and reports each BT supply's RPM
  resource type/id, parent, qcom init properties, `qcom,set`, send-defaults,
  always-send flags, boot-on/always-on state, deferred BOB `bobm=2`, S5
  `pcmd=8` probe default, the RPM-GLINK node and `clk_rf_clk2_pin` specifier.
  It also records the source-backed clock-handoff candidate, absence of a
  delayed queue on the active GLINK send path (while sleep-set uses its
  separate coalescing tree), and why exact first-request ordering cannot be
  resolved from DTB alone. The generated local report is
  `img/b3f-bt-init/vendor-rpm-init-audit.json`; the script writes only an
  offline JSON report.
- `scripts/cheeseburger_bt_firmware_probe.py` is the no-RPM Android controller
  firmware evidence tool. `capture` uses a fixed read-only adb allow-list plus
  optional explicit privileged mode, hashes boot id without storing it, keeps
  only sanitized product/soc/rom/patch, selected TLV/NVM filename and load-result
  fields from the current boot/time window, and never writes full dmesg/logcat,
  MAC addresses, pairing data or device serial. It keeps the B0 candidate
  inventory separate from runtime observations and can bind candidate hashes to
  the on-device firmware digest list; ambiguous candidates, missing logs and
  conflicting successful filenames are explicit. Controller-current fields and
  TLV-header target fields are reported in separate scopes, a successful file
  open alone is not a download success, and global download completion is
  correlated only after the open; unrelated dmesg `soc: qcom` paths are not
  controller fields. `analyze` replays saved log files offline without
  modifying the device.
- `bt_b3a_gcc.h` is the B3a read-only GCC snapshot model for the shared BLSP1
  AHB vote/branch and the UART3 apps branch/RCG. Provenance:
  `msm-clocks-hwio-8998.h` gives `GCC_APCS_CLOCK_BRANCH_ENA_VOTE=0x52004`,
  `GCC_BLSP1_BCR=0x17000`, `GCC_BLSP1_AHB_CBCR=0x17004`,
  `GCC_BLSP1_UART3_APPS_CBCR=0x1E004` and
  `GCC_BLSP1_UART3_APPS_CMD_RCGR=0x1E00C`; `clock-gcc-8998.c` shows the BLSP1
  AHB local vote is `BIT(17)` of 0x52004 and the UART3 app clock is a separate
  branch; `clock-local2.c` gives the RCG offsets (+4 CFG, +8 M, +0xC N,
  +0x10 D) and bit fields. The touch QUP5 on BLSP1 already reads 0x52004 and
  0x17004 at runtime. Only the nine whitelisted words are read; nothing is
  written and a set vote/branch is explicitly not ownership.
- `bt_b3b_uart3_clock.h` is the host-modeled, reversible UART3-only clock test.
  It prechecks that the shared BLSP1 AHB vote (bit17), branch state (nibble
  0/2) and BCR ARES=0 are all ready and re-checks them before/after each
  step, then (only if UART3 branch is off and its RCG root is off/idle)
  programs the fixed 7.3728 MHz configuration `M=384`, `N=~15241`,
  `D=~15625`, `CFG=(src 6 | div 1 | MND mode 2)` = 0x2601, triggers
  CONFIG_UPDATE, enables the RCG root and the UART3 apps branch, observes
  briefly, then disables the branch/root and restores the saved baseline
  (verified). Writes are masked to writable fields only (CFG 0x371F, CMD
  0x3, CBCR 0xF7003); status bits (CMD bit31, dirty bits, CBCR nibble
  31..28) are never written, and vote/BCR/AHB CBCR are read-only. Shared
  vote/branch on is explicitly not ownership; branch status is not a
  frequency measurement. Timeout/external change/read failure stop rules are
  covered by the fake-MMIO host tests. `cfg-updated` and `branch-off` traces
  carry the polling loop's final real read, not the pre-update/pre-disable
  value. An optional `uartdm_read` callback adds B3b2: only after the branch is
  verified on and before it is disabled, the adapter reads UARTDM MR1 (0x0)
  and MR2 (0x4) from the v1.4 core window `0x0c171000+0x200` mapped read-only.
  That is a register-reachability probe only (MR1/MR2 are side-effect-free
  mode fields, not the v1.3 alias pairs); it does not prove baud rate, pad
  mux, power, BAM, CTS or WCN3990. A read failure or all-ones sentinel is a
  recoverable stop and still restores the clock baseline.
- `scripts/cheeseburger_bt_power_probe.py` is the B3c Android-side, read-only
  power/pin evidence tool.  `capture` uses only a fixed allow-list of `adb`
  read commands.  Default mode never invokes `su`; the explicit `--privileged`
  option uses an already-authorized on-device `su` only for those same fixed
  read commands and never roots, remounts, writes, or changes radios.  It
  summarizes the live FDT Bluetooth supplies, regulator
  state/use-count and downstream `regulator_summary`, separate Bluetooth/Wi-Fi
  rfkill/net state, read-only Android `settings`/`dumpsys bluetooth_manager`
  switch state, clock and GPIO45-48 pinmux debugfs excerpts, and sanitized
  dmesg/logcat excerpts (including IBS/UART handshake lines when available).
  Existing-but-unreadable sysfs attributes and denied debugfs paths are reported
  as `denied`, not as an observed rail delta.  Raw FDT, boot_id, device serial
  and MACs are never persisted.  `diff` requires the same boot hash and expected cheeseburger
  board across an off-before / on / off-after triplet and reports whether S3
  or S4 gained and released a software use-count delta.  It explicitly marks
  shared rails, missing/denied nodes and physical voltage identity as unknown;
  sysfs/debugfs cannot prove a microvolt measurement or that two regulator
  objects are the same board input.  The static reference records the audited
  vendor `qca,bt-vdd-io-supply -> pm8998_s3 (1.352V)` versus mainline
  `vddio-supply -> vreg_s4a_1p8 (1.8V)` mismatch and the per-pin TX/RX/CTS/RFR
  back-feed preconditions; it never changes pinmux or power.
- `bt_b2_tlmm.h` is the B2 read-only TLMM snapshot model for GPIO45-48
  (BLSP1 UART3). `pinctrl-msm8998.c` puts GPIO45-48 on the EAST tile
  (`0x900000`), `0x1000` stride, ctl at +0 and io at +4, so the window is
  `0x03d2d000..0x03d30008` (the working touch driver uses the same formula
  for GPIO87). `pinctrl-msm.c` maps the block without a clock gate and reads
  ctl/io with plain `readl` (no read side effects; interrupt status is
  write-acknowledged). Only the eight ctl/io words are whitelisted; no
  interrupt, UART/BAM, GCC or PMIC register is reachable.

`tests/hci_version.c` covers H4 framing, standard Read Local Version, CTS and
response timeout, stale callback, IBS lost ACK, and the power/rollback state
machine: last-vote failure keeps the ticket, unknown (lost ACK) keeps the
ticket and blocks new holders, duplicate acquire/release, partial failure with
dependent retained and independent cleanup, retry, and the Wi-Fi shared ticket.

`tests/bt_b4_uartdm_status.c` covers the seven-offset whitelist and forbidden RF/TF/v1.3 aliases, zero-read gate rejection, BAM/PIO gating, SR/ISR/DMEN decode, loopback and unconfigured-pin/power unknowns, read failure/sentinel stop, and the explicit pin/power/PIO proof cases.  `tests/qca_version.c` covers the exact vendor command bytes, byte-wise vendor
event reassembly, async/wrong-response filtering and fail-closed on bad
length/status/zero ids, CTS/response timeout and stale generation, TLV patch
header parsing and binding cross-check, and exact version selection from the
three offline CR pairs (11/20/21) with rejection of unknown, ambiguous and
misnamed entries.  It also covers the evidence/session binding: one-shot
capture, cross-session and cross-transport rejection, duplicate/consumed token
rejection, reset/generation/rebind/release/timeout/disconnect invalidation,
early/truncated H4 responses, download-boundary gating (pre-download token is
UNREAD before authorization), same-address request reuse without token
resurrection, stale callback generation, and a normal pre-download authorize
followed by a separate post-download request/read and classify.

`tests/bt_b2_tlmm.c` covers the GPIO45-48 EAST geometry, the 8-address
whitelist with neighbouring/touch/WEST windows refused, register field decode
and the PVT1 `blsp1_uart3_on` / sleep words.

`tests/bt_b3a_gcc.c` covers the nine-word GCC whitelist, the BLSP1 vote bit,
branch status nibble decode (0x0/0x2 on, 0x8 off), BCR reset bit, RCG root
enable/status and CFG src/div/MND decode.

`tests/build/test_cheeseburger_bt_power_probe.py` covers the fixed read-only
allow-list, FDT/regulator/rfkill/pinctrl parsing, serial/boot-id/MAC
redaction, permission-denied unknown states, same-boot/board rejection, and
shared S3 versus distinct S4 use-count/state deltas.

`tests/bt_b3e_power.c` independently checks exact cold and warm transaction
sequences for S5, L25, BOB and `RF_CLK2_PIN` (plus S3/L7/L17), including
merged cold enable batches, warm voltage-before-enable separation, KVP order,
ACK/no-ACK boundaries, BOB `bobm=2`, BOB `pcv1` wait semantics (PIN_CTRL_VOLTAGE1 is outside
vendor `power_level_params`, so downward pcv1 still requests ACK), immediate clock-active ACK,
and buffered clock-sleep non-ACK. It covers
first sleep divergence with an unchanged numeric cache, re-equal behavior,
sleep buffered-path failure, baseline session/generation rejection, stale/duplicate/bad
ACK correlation, reentrancy, partial rollback and retry, timeout isolation,
consumer preservation, and proves no transaction targets S4. B3f cases also
cover queued-no-ACK/buffered-sleep vs remote-confirmed cell state, partial
release, recovery blocked across disconnect/reboot until same-session per-cell
readback, stale same-value/source/non-pending confirmation rejection, stale ACK
on a no-ACK release, no transfer of clock ACK proof to regulators, and the
host force-ACK policy on active withdrawals with buffered sleep excluded.
`tests/bt_b3e_capture_replay.c` replays the sanitized 2026-12-29 Android
capture order (OFF→ON→OFF) without raw logs, PIDs, msg_ids or timestamps.  It
compares resource, set, key/value, order and wait policy against the actual
`wcn_bt_power.h` B3e generator for the initialized Android incremental state;
it excludes the independent `clk2`/id0 BIMC rate request from the BT power
ticket and treats fake submit ACKs as simulation only (captured `DEADFEED` is
corroborating wait-policy evidence, never ACK success; absence alone is not
treated as no-ACK proof).  The fixture is not a cold-boot owner baseline.

`tests/bt_b3b_uart3_clock.c` is the fake-MMIO write-set and fault-injection
suite: precheck failures cause zero writes; the happy path writes only the six
UART3-exclusive words with writable-mask compliance and restores the baseline;
update/root/branch timeouts, external shared-state change, sentinel reads and
write errors stop as designed (recoverable restore vs unknown stop). The B3b2
cases prove the optional MR1/MR2 callback is called only inside the
branch-on/root-on window, is skipped on pre-window failures, and a probe read
failure or sentinel triggers restore and baseline equality. Trace-order
assertions cover the post-state `cfg-updated`/`branch-off` values.

Compile and run locally with C11 warnings as errors:

```sh
zig cc -std=c11 -Wall -Wextra -Werror drivers/Bluetooth/tests/hci_version.c -o /tmp/hci_version
zig cc -std=c11 -Wall -Wextra -Werror drivers/Bluetooth/tests/qca_version.c -o /tmp/qca_version
zig cc -std=c11 -Wall -Wextra -Werror drivers/Bluetooth/tests/bt_b2_tlmm.c -o /tmp/bt_b2_tlmm
zig cc -std=c11 -Wall -Wextra -Werror drivers/Bluetooth/tests/bt_b3a_gcc.c -o /tmp/bt_b3a_gcc
zig cc -std=c11 -Wall -Wextra -Werror drivers/Bluetooth/tests/bt_b3b_uart3_clock.c -o /tmp/bt_b3b_uart3_clock
zig cc -std=c11 -Wall -Wextra -Werror drivers/Bluetooth/tests/bt_b3e_power.c -o /tmp/bt_b3e_power
zig cc -std=c11 -Wall -Wextra -Werror drivers/Bluetooth/tests/bt_b3e_capture_replay.c -o /tmp/bt_b3e_capture_replay
/tmp/hci_version && /tmp/qca_version && /tmp/bt_b2_tlmm && /tmp/bt_b3a_gcc && /tmp/bt_b3b_uart3_clock && /tmp/bt_b3e_power && /tmp/bt_b3e_capture_replay
python scripts/cheeseburger_bt_b3f_init_audit.py --dtb ../img/vendor-kernel.dtb --output ../img/b3f-bt-init/vendor-rpm-init-audit.json
```

B3c Android capture is intentionally manual around the Bluetooth toggle (the
tool never toggles radios and never invokes `su`):

```sh
python scripts/cheeseburger_bt_power_probe.py capture --phase off-before --output off-before.json
# user enables Bluetooth manually
python scripts/cheeseburger_bt_power_probe.py capture --phase on --output on.json
# user disables Bluetooth manually
python scripts/cheeseburger_bt_power_probe.py capture --phase off-after --output off-after.json
# already-authorized rooted/debug device may add --privileged to each capture
python scripts/cheeseburger_bt_power_probe.py diff --off-before off-before.json --on on.json --off-after off-after.json --output diff.json
```

If the active adb shell lacks permission to read debugfs, the capture records
`denied`/`missing` and the diff reports unknown instead of inferring a rail.
The capture never stores the transient `--serial` value, boot ID or raw FDT.

The host tests do not establish WCN3990 UART pins, power, firmware, IBS on a
real wire, a measured controller version or any device result. B0 resource
evidence and the B2/B3 boundary are in the project Bluetooth plan and
`PROGRESS.md`.
