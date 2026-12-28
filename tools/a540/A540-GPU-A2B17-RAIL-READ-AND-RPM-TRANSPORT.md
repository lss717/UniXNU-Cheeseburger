# GPU-A2b.17: PM8005 S1 read-path audit and W1/RPM unique-transport design

Status: offline implementation and design only. No image was built or booted.
No PMIC/SPMI/RPM write, voltage change, fuse access, GX action, Wi-Fi change or
new reader was introduced. Review base: `5f6488af`.

## 1. Same-value write is a no-op, not a write-acceptance test

`CheeseburgerPmic8005ProviderCore.h` checks `target_uv == baseline_voltage_uv_`
before `acquireVoltage()` and returns `Pm8005ProviderOutcome::NoChange`. It does
not call `writeVoltage()`, does not increment `write_transactions_` or
`write_bytes_attempted_`, and does not set `own_voltage_`.

The host assertions now pin this behavior explicitly:

- direct provider same-value call: `NoChange`, zero bus writes, zero write
  bytes attempted, `own_voltage=false`;
- A2b13 lease with baseline `752000 uV` and target `752000 uV`: the only write
  before release is the enable write (`write_transactions=1`,
  `write_bytes_attempted=1`, `write_kinds=[enable]`); after release there are
  two writes total, enable then disable; the voltage pair is never written.

Therefore a same-value write cannot distinguish an ignored request from an
applied request. It is cancelled as a write-acceptance experiment. The three
different facts remain separate:

- **bus completion**: a transport reports a transaction completed;
- **register state change**: a readback shows a target register changed;
- **actual rail voltage**: an independent measurement (ADC or calibrated bench)
  shows the output rail changed.

The first two do not prove the third, and the same-value no-op proves none of
the second or third.

## 2. PM8005 S1 FTS426 read-path audit

The observed S1 type/subtype is `0x1c/0x0a` (FTS426). In pinned LineageOS
`9932c9e3`:

- `drivers/regulator/qpnp-regulator.c` maps `FTS426` to the FTSMPS2/FTSMPS426
  operations;
- `qpnp_ftsmps426_ops` exposes enable, disable, is_enabled, set_voltage,
  get_voltage, list_voltage, mode, and enable_time callbacks;
- no `VREG_OK`, `PGOOD`, `POWER_GOOD`, `PWR_OK`, `get_status` or ADC callback is
  present in this driver;
- `qpnp_regulator_common2_get_voltage()` returns cached COMMON2 setpoint
  (`ctrl_reg[MSB/LSB] * 1000`), not a measured output;
- the PVT1 `pm8005_s1` node has no interrupt, PGOOD, VADC or RRADC child
  binding. `/soc/qcom,spmi@800f000/qcom,pm8005@5/regulator@1d00` (S4) is
  `status = "disabled"` in the actual PVT1 DTB, so this board does not enable
  the generic two-phase S1+S4 configuration.

Absence from the pinned driver and DTB proves that no **platform-proven** S1
PGOOD/VREG_OK source is available. It does not prove that silicon has no hidden
undocumented status bit; guessing a new SPMI register is not permitted.

## 3. VADC and RRADC: channels, calibration, conversion side effects

### PM8998 VADC

PVT1 has `/soc/qcom,spmi@800f000/qcom,pm8998@0/vadc@3100` with 11 described
channels: `ref_gnd`, `ref_1250v`, `die_temp`, `xo_therm`, `msm_therm`,
`ufs_therm`, `pa_therm0`, `pa_therm1`, `quiet_therm`, `vph_pwr` (register
`0x83`) and `vcoin` (`0x85`). PM8005 has no VADC node. No channel names PM8005
S1, `gfx_corner`, or an Adreno/GPU rail.

`vph_pwr` is a PM8998 system-supply channel and cannot be substituted for the
PM8005 S1 output. The pinned driver's VADC calibration is also not a passive
register read:

- absolute calibration converts the 1.25 V and 0.625 V reference channels;
- ratiometric calibration converts VDD_VADC and GND reference channels;
- `vadc_measure_ref_points()` builds the runtime `dx/dy/gnd` graph;
- `vadc_do_conversion()` writes mode, channel select, decimation, settling,
  averaging, enable, and `VADC_CONV_REQ`, waits for EOC, reads raw data, then
  disables the block.

Thus a VADC read requires controller configuration and conversion writes; even
an unrelated channel is not a side-effect-free passive observation. The vendor
PVT1 DTB also uses `qcom,calibration-type` and `qcom,pre-div-channel-scaling`
property names, while the pinned Lineage VADC driver reads
`qcom,ratiometric` and `qcom,pre-scaling`, so that vendor channel binding cannot
be treated as a validated XNU implementation.

### PMI8998 RRADC

PVT1 has `/soc/qcom,spmi@800f000/qcom,pmi8998@2/rradc@4500` with no child
channel nodes. The pinned driver's static channel table is:

`batt_id`, `batt_therm`, `skin_temp`, `usbin_i`, `usbin_v`, `dcin_i`, `dcin_v`,
`die_temp`, `chg_temp`, `gpio`, `chg_temp_hot`, `chg_temp_too_hot`,
`skin_temp_hot`, `skin_temp_too_hot`.

There is no PM8005 S1 or GPU-rail channel. `rradc_post_process_volt()` uses the
fixed 8x/2.5 V full-scale formula; no S1 calibration table exists. Normal RRADC
channels read status/data after the block has conversion data, but the special
`USBIN_V` path explicitly writes the every-cycle trigger and switches
continuous mode before reading, then restores both. The current XNU tree
already has exactly such an `USBIN_V` diagnostic in
`PmicButtons::readUsbInVoltage()`: it uses `rradcUpdate()` writes through the
shared `chargerLane_` and SPMI lock. It is gated by
`cheeseburger-battery-usbin-adc` and is unrelated to PM8005 S1.

### PGOOD semantics

No S1 PGOOD/VREG_OK is available from the known driver or DTB. If a future
authoritative source supplies one, PGOOD can only indicate that the associated
rail is valid/within its window. It cannot provide a millivolt value, load
current, or prove which rail is measured.

## 4. Current XNU, UEFI and external state

- XNU runtime contains only the default-off A2b.14 PM8005 observer path; its
  write callbacks are null and there is no production PM8005 write callback.
- XNU's only existing RRADC path is USBIN_V in `PmicButtons`, not S1.
- No XNU VADC, PGOOD, VREG_OK or GPU-rail ADC implementation was found.
- UniXNU UEFI source only requests NPA `/pmic/client/touch_screen`; vendor UEFI
  source is unavailable and the handoff remains unknown.
- External consumer state remains unknown; `w1=0` and software enable bit 0 are
  not exclusion or rail measurements.

Conclusion: **no safe, platform-proven, side-effect-free PM8005 S1 actual-voltage
or PGOOD read source exists on PVT1.** Do not build another PMIC snapshot image
or run a same-value write experiment.

## 5. W1/RPM unique-transport integration design

This section is a design for the mainline RPM/W1 owner. It is not wired into
the GPU branch and does not change Wi-Fi or main.

### Current call sites and competing paths

Reviewed read-only against main `c8a3e460d1e597248ed979ad2a245fc8bd37c021`
(`NativeCheeseburgerInput.cpp` SHA-256
`88f9581b167653bf2f0f0df841c446a115d4927a1a9ce3df6ab00c93d1fd8686`):

| Function | Main line | Current direct effect |
| --- | ---: | --- |
| `w1RpmIrqMap` | 1123 | maps RPM IRQ page |
| `w1RpmSendFrame` | 1131 | writes TX FIFO/head, acknowledges IRQ |
| `w1RpmScan` | 1152 | reads/parses RX frames, does not own the queue |
| `w1RpmVersion` | 1224 | maps ring, sends VERSION/ACK, scans RX |
| `w1RpmReadToc` | 1345 | reads and parses RPM TOC |
| `w1RpmTxAppend` | 1362 | writes TX FIFO/head, acknowledges IRQ |
| `w1RpmOpenPoll` | 1399 | advances RX tail, consumes frames and sends ACKs |
| `w1RpmOpen` | 1508 | maps ring and drives version/open handshake |
| `w1RpmParseAnswer` | 1630 | legacy parser; sets `answered` before msg# match |
| `w1RpmRequestPoll` | 1684 | advances RX tail, parses replies |
| `w1RpmRequest` | 1743 | maps ring, submits one request, polls |
| `w1RpmKvpRequest` | 1819 | submits fixed 14-word KVP request |
| `w1RpmVoteRequestKey` | 1852 | request helper |
| `w1RpmVoteRequest` | 1861 | request helper |
| `w1RpmVote` | 1870 | maps ring, sends `rwcx/rwmx` votes (historical 384 only) |
| `w1MssClockEnable` | 2018 | maps ring for MSS clock voting; separate GCC operations |
| `w1MssProxyClockVotes` | 2202 | maps ring for MSS proxy votes |
| `w1MssMbaStart` | 2968 | MSS/Q6 experiment, not a GPU MX transport |

Direct RX-tail writes are at lines 1467, 1726, 1735; direct TX-head writes at
1143 and 1390; direct IRQ writes at 1147 and 1394; direct RPM RAM maps start at
lines 1250, 1524, 1757, 1884, 2035, 2219. Probe entry calls appear at
3717-3731. Main has no `SharedRpmOwner`, `RpmSingleReaderChannel`,
`MxVoteManager`, or `CheeseburgerRpmMxCore` integration.

### Target boundary: one owner, one transport, no second reader

```text
main boot RPM owner (only mapper/IRQ/ring owner)
        |
        +-- one RpmTransport adapter (14-word submit + complete reply receive)
        |
        +-- SharedRpmOwner.installProduction()
                 |
                 +-- one RpmSingleReaderChannel.claim()
                         |
                         +-- one MxVoteManager
                                 +-- MxClient::Wifi (existing mainline)
                                 +-- MxClient::Gpu  (future GPU client)
W1 diagnostics: owner-only client or disabled; never a second reader
```

The GPU branch may receive a `RpmTransport` adapter only through the existing
`SharedRpmOwner`; it must not map `0x778000`, touch RPM IRQ, or instantiate a
second channel. A local `RpmSingleReaderChannel::claim()` is serialization
inside one object, not proof of global exclusivity.

### RX dispatch contract

The unique owner is responsible for the raw ring and classifies each complete
frame before any client sees it:

1. **Stability gate:** read `tail/head` and `rpmBytes`; require 8-byte
   alignment, valid bounds, stable indices, and bounded available data. A
   changed or malformed queue fails closed and quarantines the transport.
2. **Frame validation:** decode `cmd`, `p1`, `p2`, and for `cmd=9/12` read
   `chunk/left`; use `cb_smem::rpmFrameBytes`; reject truncation, overrun,
   misalignment, or unsupported command.
3. **Handshake frames:** `cmd=0` VERSION, `cmd=1` VERSION_ACK, `cmd=2` OPEN
   (`rpm_requests` exact name/length), and `cmd=4` OPEN_ACK are owned by the
   owner handshake state machine. They must never be delivered to the GPU
   client. Only after the owner validates all handshake conditions is
   `OpenReady` true.
4. **Data chunks:** `cmd=9/12` are bounded reassembly records. A non-final
   chunk (`left > 0`) is never a completed request. Overflow, gaps, or
   unexpected reassembly state quarantine the transport.
5. **Reply demux:** only a complete final payload is parsed with the strict
   `parseRpmReply` contract. A `msg#` item must match exactly one pending
   request and `err` must be absent. Stale, duplicate, late, malformed, or
   unmatched replies are dropped/quarantined and never mark a request
   successful. The old `w1RpmParseAnswer` rule "any msg#/err makes answered"
   is not suitable for production.
6. **Tail commit:** the owner advances the RX tail once per consumed,
   validated frame. On malformed/partial data it stops without exposing
   partial bytes or repeatedly rewinding the ring.

### Baseline plan

The sole owner must capture both Active and Sleep `rwmx/id0` baseline values
for `vlvl` and `swen` before any GPU request. It must record an authoritative
source (`OwnerBoot` or `OwnerReconciled`) and stable/current values. The
historical W1 384 ACK, software regulator caches, and voltage readback are not
baseline evidence.

`MxVoteManager` remains the aggregation point: Wi-Fi and GPU are separate
`MxClient` entries; the manager sends only when the max of baseline plus client
demands changes. If either set has an unknown baseline or concurrent change,
no vote is submitted.

### Handoff and rollback sequence

1. Boot owner creates the single transport and completes version/open
   handshake; W1 raw selection or ring touch latches quarantine for the boot.
2. Owner proves owner identity, single reader/writer, transport binding, RX
   dispatch ownership, quiescent queues, and absence of external consumers.
3. Owner captures and validates the Active/Sleep MX baselines.
4. `SharedRpmOwner.installProduction()` accepts the evidence; its
   `acquireMxChannel()` is called once by `MxVoteManager`.
5. GPU registers only `MxClient::Gpu` demands on the shared manager. No GPU
   path maps or polls RPM rings.
6. Release clears only GPU demands; Wi-Fi/baseline remain. Timeout, malformed
   reply, duplicate/stale reply, conflict, or unknown ownership enters a
   retained-unknown state and stops; there is no blind retry or second reader.

### Migration work required later in main

- Extract the current `w1Rpm*` direct ring operations into one owner
  `RpmTransport` adapter.
- Move handshake and RX dispatch into that adapter; expose no MMIO pointers.
- Capture/export authoritative Active/Sleep baselines before GPU handoff.
- Keep W1 diagnostics behind the same owner or disable them when production
  ownership is armed.
- Keep `w1MssClockEnable`/`w1MssProxyClockVotes` as separate MSS clock work;
  do not use them as GPU MX transport.
- Only after that mainline integration, wire the GPU `SharedRpmOwner` /
  `MxVoteManager` client behind explicit boot admission.

No mainline or Wi-Fi file is changed by this round. The current GPU protections
(`authorizes_write=false`, `runtime_write_permit=false`, RPM/W1 exclusion and
no production callback) remain unchanged.
