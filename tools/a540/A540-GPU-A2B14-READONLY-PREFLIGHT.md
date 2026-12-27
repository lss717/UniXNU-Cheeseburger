# GPU-A2b.14: default-off read-only PM8005 S1 preflight

Status: kernel wiring, host replay and static/source audit are implemented. No
on-device run or PMIC/RPM/GPU write has been performed. Review base:
`401da8b6b97023ca5a6bb35047837bf691c64d36`.

## Scope

`cb-gpu-a2b14=1` selects a single, default-off read-only preflight after the
key instance's `pmic_.init()` has succeeded. Selecting it suppresses the old
A1/A2a/A2b probes in `native_cheeseburger_input_start()` and also suppresses
the raw `w1` diagnostic block in `inputThread`; if an old GPU probe or a
nonzero `w1` argument is also present, the A2b.14 gate returns a conflict and
performs no reads. The gate is one-shot and requires an exact value of `1`.

The adapter reuses the existing `PmicButtons` shared SPMI lock and a fresh
local `SpmiLane`. It does not instantiate a second PMIC manager, map an RPM
ring, open an RPM transport, consume an RPM queue or send a vote.

## Read-only binding

`Pm8005S1ProviderCore::capture()` now requires only the five read callbacks:

- `read_voltage_pair` (`0x40/0x41`)
- `read_mode` (`0x45`)
- `read_enable` (`0x46`)
- `read_upper_limit_pair` (`0x68/0x69`)
- `read_step` (`0x61`)

`CheeseburgerGpuA2B14.h` binds exactly those five callbacks through the
existing `spmiReadAt()` / `spmiReadPairAt()` helpers and sets
`write_voltage_pair=nullptr`, `write_enable=nullptr` and `wait_us=nullptr`.
The adapter calls only `provider.capture()`; it never calls `arm()`,
`setEnabled()`, `setVoltage()` or any restore API. `Pm8005S1ProviderCore::arm()`
still requires the full read/write/wait callback set, so the read-only adapter
cannot accidentally enter the write state machine.

The observer channel's command register writes are SPMI read-command MMIO
writes (`obs_cmd`). They are not writes to PM8005 peripheral registers
(`pmicwr=0`, `provider_wr=0`, `wr_cb=0`). The expected successful path is two
identity reads (`TYPE` `0x1c`, `SUBTYPE` `0x0a`) plus five capture reads,
for seven observer commands total.

## What the preflight observes

Before any identity or provider read, the adapter scans the 512-entry SPMI
v3 APID mapping table and the ownership table under `pmic_.lock_`, and
snapshots the existing PmicButtons consumer APIDs, owners and dedicated lanes
in the same lock-held section. It requires:

- one and only one APID mapping to PPID `0x514` (SID 5, peripheral `0x14`);
- ownership low three bits equal to EE0 and no reserved ownership bits;
- no collision with the known PmicButtons APIDs, no foreign known owner, no
  active/poisoned known consumer lane;
- a clean local probe lane before the transaction (`generation=0`, inactive,
  unpoisoned);
- exact FTS426 identity `0x1c/0x0a` before configuration reads;
- all five configuration reads; and
- configuration equality with this unit's A2b.4 reference baseline
  (`set=0x02f0`/752 mV, `mode=0x06`, `enable=0x00`, `ULS=0x0460`/1120 mV,
  `step=0x81`/4363 uV/us), while still treating the configuration as
  software-disabled rather than claiming an actual rail voltage.

Any mapping, ownership, consumer, lane, identity, capture or baseline
mismatch produces a non-`ok` result and stops. The adapter never retries a
failed command and never follows a failure with a write.

### Ownership semantics from the pinned v3 arbiter

The audit pins LineageOS `9932c9e3` `drivers/spmi/spmi-pmic-arb.c`:

- v3 uses mapping offset `0x0800 + 4*apid` and ownership offset
  `0x0700 + 4*apid`;
- the ownership field mask is `0x7`;
- `pmic_arb_find_apid()` records the field as both `irq_owner` and
  `write_owner` (`write_owner = irq_owner`);
- v3 selects `pmic_arb_mode_v1_v3`, which returns mode `0600` without an
  owner comparison. Therefore source review proves the ownership field value
  and the v3 mode rule, but not that hardware grants/denies a transaction
  solely from that field; the preflight keeps the conservative EE0 gate and
  reports `read_owner=unknown` because v3 exposes no independent read-owner
  field;
- an observer read command is issued through `pmic_arb_set_rd_cmd()` in the
  observer window, distinct from a PMIC peripheral write.

The absence of a visible conflict is explicitly **not** proof of global RPM
or SPMI exclusivity. The COM says
`isolation w1=0 prior_gpu=0 new_rpm_reader=0 rpm_global=unknown` and the
evidence line lists `global-owner`, `separate-read-owner`, `rail`, and
`write-accept` as unknown.

## COM acceptance

Successful output includes short `CB-GA2B14` records of the form:

```text
CB-GA2B14 stage=gate source=bootarg arg=1 mode=readonly-preflight result=open
CB-GA2B14 map result=ok matches=1 apid=<N> own=0 raw=<map>
CB-GA2B14 ownership apid=<N> ppid=514 sid=5 per=14 own=0 raw=<owner> wr_ee=0 irq_ee=0 read_owner=unknown
CB-GA2B14 identity result=ok type=1c subtype=0a reads=2
CB-GA2B14 capture result=success reads=5 wr_txn=0 wr_cb=0
CB-GA2B14 probe-lane before g=0 a=0 p=0
CB-GA2B14 probe-lane after g=7 a=0 p=0
CB-GA2B14 baseline internal=1 reference=1 drift=0 compat=1
CB-GA2B14 writes obsreads=7 obs_cmd=7 pmicwr=0 provider_wr=0 wr_cb=0 err=0
CB-GA2B14 stage=done result=ok obsreads=7 obs_cmd=7 pmicwr=0 provider_wr=0 wr_cb=0 err=0
```

`audit.verify_a2b14_com()` in `a2b14_readonly_preflight_audit.py` parses these
records, requires one `stage=done`, rejects nonzero `pmicwr/provider_wr/wr_cb`
and rejects observer-count, mapping, identity, lane or baseline mismatches.
The on-device run must stop immediately on any `result=skip`/non-`ok`, a fault,
a timeout, or any mismatch; there is no retry.

## Offline verification and remaining blockers

The host regression `tests/macos/cheeseburger_gpu_a2b14_core.cpp` and
`tests/a540/test_cheeseburger_gpu_a2b14.py` cover default-off and all-conflict
gating, read-only provider capture, write-callback nulling, mapping/owner/
consumer/lane failures, identity/capture failures, observer-count and write
counter mismatches, baseline validity/drift and sequential replay. The audit
evidence is `evidence/20g81-a2b14-readonly-preflight.json`; it is
`hardware_access=false`, `device_run=false`, `runtime_write_permit=false`.

Remaining blockers before any write work:

- no on-device A2b.14 result yet; this image only prepares the read-only run;
- global exclusive RPM/SPMI owner and quiescence are not proven;
- actual rail voltage, calibrated PM8005 target and write acceptance are not
  observed;
- no production shared RPM owner/transport, CPR4 calibration, mem-acc,
  gfx3d root-clock or GX GDSC write owner is present.

Do not turn a successful A2b.14 read into a voltage/clock permit, do not send
an RPM/PMIC write, and do not touch Wi-Fi/Data.
