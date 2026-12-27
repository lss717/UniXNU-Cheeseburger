# GPU-A2b.13: typed lease/provider integration and PM8005 two-byte SPMI core

Status: offline implementation, mock-bus regression and source audit only. No
kernel image, device run, SPMI/MMIO/RPM operation, PMIC write, voltage/clock
change, Wi-Fi/Data change or GPU submission was performed. Review base:
`faa24617d7befb3ca23ed807971f1157c7e94a4d`.

This step closes the A2b.12 integration bug: the lease must not treat a failed
provider callback as a clean boolean failure. A real PM8005 unknown write can
leave `own_voltage`/`own_enable` true inside the provider, while the old lease
only set `held_mask` after success and immediately started rollback. That could
lose a retained bit when the baseline was disabled, or clear/mis-handle an
externally enabled baseline.

## 1. Structured provider result

`CheeseburgerGpuProviderResult.h` is now the common result contract. It keeps
these facts separate:

- `ProviderWriteEffect`: `None`, `Applied`, or `Unknown`;
- `ProviderVerification`: `NotRequired`, `Verified`, `Failed`, `Conflict`, or
  `TimingFailed`;
- `held_by_us`: the provider still considers the resource ours;
- `rollback_safe`: the caller is permitted to continue/reverse after this
  result.

The concrete provider outcome is adapted in `CheeseburgerGpuPmic8005LeaseAdapter.h`.
`WriteUnknown`, post-write readback failure, timing failure, and conflict all
map to `rollback_safe=false`. A concrete `NotApplied` write maps to
`NotApplied` plus `rollback_safe=false` because `Pm8005S1ProviderCore` has
latched `faulted`; it is not safe to assume that the provider can be used for
a rollback.

`SupplyLeaseMachine` no longer uses boolean provider callbacks. It records the
last `ProviderOperationResult` and updates the resource mask before deciding
whether to continue, roll back, or retain:

- unsafe acquire results immediately enter `RetainedUnknown`; the current
  step's `held_by_us` or possible write effect is merged into `held_mask`
  before `retained_mask` is snapshotted;
- safe definite failures may enter reverse rollback;
- release/restore failures retain the current resource and all prerequisites,
  and stop without issuing any further disable or downstream command;
- a completed write with no retained ownership is treated as inconsistent and
  retained rather than silently forgotten.

PM8005 enable and voltage now have separate bits:

```text
kLeasePm8005EnableBit = bit 0
kLeasePm8005VoltageBit = bit 5
kLeasePm8005Bit = enable | voltage  (compatibility mask)
```

This fixes the case where an externally enabled baseline was not ours: only a
voltage change creates and clears the voltage bit; the external enable bit is
never set, claimed, or disabled. For a disabled baseline with the target equal
to the baseline voltage, the provider's no-op leaves no voltage obligation.
Repeated release calls cannot clear one half while the other half is still
held.

## 2. Real two-core mock-bus regression

`tests/macos/cheeseburger_gpu_a2b13_lease_provider.cpp` links the actual
`Pm8005S1ProviderCore` to the actual `SupplyLeaseMachine` through the typed
adapter, with only a fake PM8005 bus and fake non-PMIC providers. It covers:

- baseline disabled, differing target: enable bit and voltage bit are separate;
  acquired writes `0x80` then `bc 02`; reverse writes `f0 02` then `0x00`;
  waits are `500/6/6 us`; all masks return to zero on `Released`;
- baseline enabled, differing target: no enable write, no disable write, only
  two voltage writes; the external enable is not claimed as ours;
- baseline disabled, target equal to baseline: one enable write, no voltage
  write, no voltage bit, one disable write;
- enable write `NotApplied`: provider latches `faulted`; lease ends
  `RetainedUnknown`, retains prerequisites, emits no rollback and no later
  step;
- enable write `Unknown`: provider and lease both retain the enable obligation;
  no voltage/corner/MX/disable step follows;
- enable applied then readback timeout: retain enable, no downstream steps;
- voltage applied then readback timeout: retain enable and voltage, no later
  step;
- voltage applied then timing failure: retain both obligations, no retry;
- an externally enabled baseline with a voltage readback failure retains only
  our voltage bit, never claims the external enable, and sends no disable;
- a conflict after enable succeeded retains the prerequisite enable bit and
  does not invent a voltage obligation when no voltage write happened;
- external enable/voltage conflict: no write, no rollback, retain required
  state;
- unknown restore failure: prior resources unwind until the PM8005 restore,
  then both PM8005 bits remain retained and the final disable is never sent;
- conflict during restore: no write, no disable, both PM8005 bits retained;
- after every retained outcome, repeated ticks produce no additional provider
  calls, writes or MX steps.

The regression also asserts the structured `last_provider_result` fields, so a
passing run proves the lease observed the provider's effect, verification,
ownership and rollback permission, not just a boolean.

## 3. PM8005 S1 two-byte SPMI command core

`CheeseburgerPmic8005SpmiWriteCore.h` adds a pure command encoder and gate for
the one S1 transaction:

```text
SID 5, PPID 0x514, EE0
offset 0x40, length 2
EXT_WRITEL command word 0x0401
data word = lsb | (msb << 8)
```

The exact byte count is pinned from LineageOS `9932c9e3`
`drivers/spmi/spmi-pmic-arb.c` (`PMIC_ARB_WDATA0`, `pmic_arb_write_cmd`,
`SPMI_CMD_EXT_WRITEL`, `pmic_arb_fmt_cmd_v2`). The encoder accepts only
`offset=0x40, length=2` and rejects `0x40/len=1`, `0x41/len=1`, `0x41/len=2`,
length 0/3, and null output. This prevents two split one-byte writes from being
represented as the COMMON2 voltage update.

The transaction gate requires all of:

- existing `PmicButtons` shared SPMI owner;
- caller-held shared lock;
- dedicated observer lane;
- unique `0x514` EE0 mapping;
- `0x514` write owner EE0;
- a valid, non-reserved mapped APID;
- the full A2b.10 RPM owner evidence, including no W1 raw selection/ring touch
  and no second reader/writer.

The core calls `spmiLaneBegin()` and emits the callback exactly once. A
completed/rejected result completes the lane; an unknown result poisons the
lane through `spmiLaneTimeout()`, and a later call cannot reuse it. A blocked
gate or invalid/split command never starts the lane or calls the emit callback.

`tests/macos/cheeseburger_pmic8005_spmi_write_core.cpp` uses a fake bus and
checks the exact command/data words, one emit per transaction, split-write
rejection, every gate blocker, W1/RPM conflict blocking, poisoned-lane
rejection, and null callback handling. It is a host test only; no callback is
provided by a production driver and `CheeseburgerPmic.h` / `NativeCheeseburgerInput.cpp`
do not include this header or expose a write entry.

## 4. Remaining blockers and first missing on-device evidence

The file `evidence/20g81-a2b13-lease-provider.json` records the offline result
and the seven pinned `spmi-pmic-arb.c` facts. It is `hardware_access=false`,
`runtime_write_permit=false`, `kernel_wired=false`, and
`production_pmic_write_entry=false`.

The first missing on-device evidence is **not** another A2b.4 read snapshot and
not a fuse read. It is a controlled observation that the existing single SPMI
owner actually accepts the one **two-byte `0x40/0x41` EXT_WRITEL** transaction
under the shared lock/dedicated lane, followed by exact readback and the
modeled 500 us enable/slew timing, with the external baseline preserved and a
reversible disable. That experiment is not authorized or wired here. Before
it can be attempted, a real PmicButtons adapter must expose the bounded
transaction without a second owner/reader, and the real RPM owner/transport,
calibrated PM8005 target, CPR4 calibration, mem-acc, GPU root-clock and GX
GDSC owners still need evidence.

Stop on any unexpected command word/data, a split write, lock/lane loss,
identity/mapping mismatch, W1/RPM conflict, external baseline change, unknown
bus result, readback mismatch/timeout, timing failure, or missing calibrated
target. Do not retry, use a second reader, enable a second SPMI owner, send
RPM/PMIC writes, or touch Wi-Fi/Data from this offline version.
