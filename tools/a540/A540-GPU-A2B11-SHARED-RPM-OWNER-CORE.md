# GPU-A2b.11: one-owner RPM hand-off core and offline replay

Status: offline interface, host regression and evidence only. No kernel image,
device run, RPM/SPMI/MMIO operation, voltage/clock write, Wi-Fi/Data change,
SMMU/PAS/firmware access or GPU submission was performed. The review base is
GPU commit `debd167d7dd6b84116ec14c2e909ae684621894b`.

## 1. Goal

A2b.10 established that the main `w1RpmOpen`/`w1RpmVote`/MSS diagnostic path
is not a shared production RPM owner. A2b.11 adds the next boundary: one pure
core that owns exactly one `RpmSingleReaderChannel`, accepts production
ownership at most once, hands that single channel to `MxVoteManager` at most
once, and keeps W1 raw diagnostics permanently outside that hand-off.

`CheeseburgerSharedRpmOwnerCore.h` is not an RPM driver. It does not map the
RPM message RAM, write queue pointers, claim an interrupt, or implement a
transport. It only owns the existing transport pointer long enough to create
one reader channel and never exposes that pointer again.

## 2. Owner state and admission

`SharedRpmOwner` has four states:

| state | meaning | allowed next step |
|---|---|---|
| `Unbound` | no production admission yet | accept complete owner evidence, or select the raw W1 diagnostic |
| `ProductionArmed` | all A2b.10 owner evidence is complete and the one transport exists | hand out the single MX channel once |
| `W1RawDiagnostic` | the boot was reserved for the legacy raw W1 diagnostic | no production/MX hand-off |
| `Quarantined` | a W1/raw or second-reader conflict was observed | no recovery in this object or boot |

The production install path calls `assessRpmOwner()` from
`CheeseburgerRpmOwnerCore.h`. It requires all A2b.10 facts:

- production owner present and identified;
- global single-reader and single-writer proof;
- transport bound to that owner;
- RX dispatch owner present;
- rings quiescent;
- no W1 selection or ring touch;
- no other reader or writer.

Missing non-conflicting evidence keeps the owner `Unbound`, so a later
authoritative observation may be supplied. A W1 selection/ring touch or a
second reader/writer latches `Quarantined`; later optimistic evidence cannot
reopen it. A null transport is rejected even if the caller supplied optimistic
evidence. `acquireMxChannel()` returns the private channel at most once; a
second call returns null even after the first manager is destroyed.

The core has no hardware escape path. It contains no MMIO, SPMI, RPM build, or
transport getter. `SharedRpmOwner` is not included by `NativeCheeseburgerInput.cpp`
and is not instantiated in the kernel.

## 3. Offline replay regression

`tests/macos/cheeseburger_shared_rpm_owner_core.cpp` uses a host-only
`ReplayTransport : RpmTransport` with four fixed expected 14-word request
frames. The replay is deliberately independent of `buildMxRequest()`: the
expected wire vectors are written in the test, and a mismatch fails the host
test. The four expected request values are:

```text
active rwmx/vlvl = 128  (apply GPU demand)
active rwmx/swen = 1    (apply GPU demand)
active rwmx/vlvl = 64   (withdraw back to baseline)
active rwmx/swen = 0    (withdraw back to baseline)
```

The replay transport queues fixed msg# replies, and the test drives
`MxVoteManager` through the shared owner's one channel:

1. install complete synthetic owner evidence;
2. acquire the single MX channel;
3. establish synthetic active/sleep baselines (`64/0`, `16/0`);
4. apply the two GPU demands and consume both ACKs;
5. clear both demands and consume both withdrawal ACKs;
6. assert exactly four submitted frames and their `128/1/64/0` values.

That replay proves only the host-side hand-off and packet-order behavior. It
does not prove a real RPM owner, current baseline, voltage, PM8005 S1, or a
hardware write permit.

## 4. Important limitation

`RpmSingleReaderChannel::claim()` is an object-local exclusion proof. The
A2b.11 host regression explicitly demonstrates that two separately constructed
`RpmSingleReaderChannel` objects can each claim the same raw `RpmTransport`.
Therefore `SharedRpmOwner` cannot create global exclusivity by itself. The
`global_single_reader_proven` and `global_single_writer_proven` facts remain
mandatory evidence from the actual production owner, and production code must
not expose the raw transport pointer alongside `SharedRpmOwner`.

The current tree still has no production XNU RPM owner, no kernel transport
adapter, and no `SharedRpmOwner` instantiation. `w1RpmVote`, `w1MssClockEnable`
and the replay transport remain non-production paths only.

## 5. Remaining gates

The smallest next integration step is to provide the sole production owner's
transport adapter as the *only* implementation behind `SharedRpmOwner`, with no
raw transport getter and no second reader. Before any hardware write, the
following still need independent evidence:

- production RPM owner identity and global reader/writer exclusion;
- authoritative boot/reconciled `rwmx` active and sleep baselines;
- `PmicButtons`-owned PM8005 S1 provider and calibrated CPR4 target;
- mem-acc, `gfx3d_clk_src`, and GX GDSC ownership and reversibility;
- explicit user authorization for a bounded hardware experiment.

Until then the core stays offline. Stop on W1 selection/ring touch, any second
reader/writer, missing or quarantined owner evidence, missing baseline, unknown
MX state, rollback failure, or an attempt to expose the raw transport. Do not
retry or open another RPM channel.
