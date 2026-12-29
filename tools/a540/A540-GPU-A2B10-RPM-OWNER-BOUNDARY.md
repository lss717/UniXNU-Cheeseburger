# GPU-A2b.10: main W1/MSS RPM probes versus the A2b.9 shared-owner boundary

Status: offline review and admission-core implementation only. No kernel image,
device run, RPM/SPMI/MMIO transaction, voltage/clock write, Wi-Fi/Data change,
SMMU/PAS/firmware access or GPU submission was performed. The base for this
review is GPU branch commit `448032d1b9d30ca9f726df9bfc3c19dc50931ff2`.
`660 mV` at 257 MHz remains an offline CPR4 model prediction, not a measured
rail voltage or a write permit.

> R2.23 mainline update: `w1RpmParseAnswer` now delegates to the shared
> strict `judgeRpmV0Reply`/`parseRpmV0Reply` helper. The historical lenient
> parser description below is retained only as the original A2b.10 finding;
> current mainline evidence records the strict shared-parser state.


## 1. Pinned main-branch facts

`a2b10_rpm_owner_audit.py` verifies 25 exact source facts and the SHA-256 of
the reviewed files; the result is in
`evidence/20g81-a2b10-rpm-owner-audit.json`.

Key hashes:

| file | SHA-256 |
|---|---|
| `NativeCheeseburgerInput.cpp` | `f6cd1b67b195e766418cb0ae8d4561ec55265b84f8d1f8e5ca0b1bad7dc3b2d3` |
| `CheeseburgerRpmMxCore.h` | `6a75f5e5b208de85085ff88f65bb0ef62280e3fa3770747069e1c780220ba091` |
| `CheeseburgerRpmOwnerCore.h` | `96ffb3e85dbdfb92a8c960fdc7b3c476952ef4a7988ba2c3fd1b4913f0d09988` |
| `CheeseburgerGpuPowerLeaseCore.h` | `d9367a29436eee4544408cb90db9012f19b101f355b26df41f482fd689dc975a` |
| `CheeseburgerSmemProbe.h` | `063d8371528161ad6b4dab7755dfe17c246ff098ce43956b4836b6708f6ade23` |

What the merged main code actually does:

1. `w1RpmOpen()` is a boot-arg diagnostic selected by `w1` (probes 18–22 and
   the later MBA-start modes). It maps the PVT1 RPM message RAM directly,
   performs the VERSION/OPEN handshake, and keeps its own `w1RpmOpen*`
   globals. It has no linkage to a production RPM service or a global lock.
2. `w1RpmTxAppend()` writes the shared TX ring head directly
   (`NativeCheeseburgerInput.cpp:1409`) and rings the RPM interrupt.
   `w1RpmOpenPoll()` and `w1RpmRequestPoll()` write the shared RX tail directly
   (`:1486`, `:1754`). Empty ring pointers are checked, but that is not proof
   that another driver has no pending request or that ring ownership is
   exclusive.
3. `w1RpmKvpRequest()` reconstructs the same 14-word request layout used by the
   A2b.2 protocol. The wire layout matching is useful evidence, but the
   function bypasses `MxVoteManager`, `RpmSingleReaderChannel`, and the strict
   reply parser.
4. `w1RpmVote()` sends two requests at sample 4:
   - `rwcx` id 0, key `vlvl`, value `384` (`:1937`);
   - `rwmx` id 0, key `vlvl`, value `384` (`:1965`).
   It latches `w1RpmVoteSent = 1`, reports `answered`, `matched`, and `error`,
   and returns. It has no authoritative boot/reconciled baseline, no active/
   sleep matrix, no demand aggregation, no withdrawal, and no reverse state
   machine. The sample value `384` is not evidence of the current aggregate,
   a sleep baseline, or an authorized GPU target.
5. `w1RpmParseAnswer()` clamps a bad declared frame length to bytes received,
   marks `w1RpmRequestAnswered = 1` on any `msg#` or error item before checking
   the expected message id, and separately sets `matched`. `w1RpmVote()`
   requires `matched && !error`, so a mismatch is not reported as a successful
   vote; however the parser still stops the wait on that reply and is not a
   strict shared-owner completion primitive.
6. `w1MssClockEnable()` first sends `rwcx ma=100`, `rwcx swen=1`, and
   `rwmx swen=1` (`:2087`, `:2108`, `:2129`), then enables GCC MSS branch,
   memory, GPLL, SNoC, and MNoC controls through `w1MssBranchEnable`,
   `w1MssVoteClockEnable`, and `w1MssGateEnable` (`:2173` onward). It does not
   clear those requests, restore prior GCC bits, or produce an inverse
   sequence. Its clock target is the Q6/MSS path, not the GPU
   `gfx3d_clk_src` path. `w1MssProxyClockVotes()` adds further clock proxy
   requests but is likewise diagnostic and one-way.
7. `NativeCheeseburgerInput.cpp` contains neither `MxVoteManager` nor
   `RpmSingleReaderChannel`. The main W1 path therefore does not implement the
   shared production owner assumed by A2b.9.

## 2. Comparison with A2b.9

| property | main W1/MSS diagnostic | A2b.9 GPU supply lease | compatible? |
|---|---|---|---|
| transport | direct mapping of shared RPM RAM and manual head/tail pointer writes | injected `MxVoteManager` over the one existing owner's reader | **No** |
| packet bytes | 14-word KVP layout | same 14-word layout | wire level only |
| global exclusion | `w1` probe latch and empty-queue checks | local `RpmSingleReaderChannel` claim plus new global owner gate | **No** unless W1 is disabled and one owner is proven |
| MX baseline | none; sends 384 | requires authoritative `OwnerBoot`/`OwnerReconciled` active and sleep cells | **No** |
| MX withdrawal | none | clear own demand and wait for confirmation; retain on timeout/unknown | **No** |
| CX/PMIC interpretation | `rwcx` request with value 384/100/1 | PM8005 S1 is a separate SPMI regulator provider; CX GDSCR is separate from RPM | **No** |
| MSS clock | GCC branch/gate writes, no reverse | GPU `gfx3d_clk_src` owner with reversible reference | **No** |
| completion | permissive parser; `matched` is a second flag | exact frame, msg-id match, duplicate/stale rejection, unknown quarantine | **No** |
| repeated/concurrent use | one-shot static latches, no production serialization | explicit held/retained masks and reverse order | **No** |

Consequences:

- W1's accepted `rwcx`/`rwmx` vote is useful proof that the RPM transport
  existed and accepted a message on that boot. It is not a production
  baseline, a voltage measurement, or a rollback result.
- W1 and the future GPU power lease must be mutually exclusive in one boot.
  A completed W1 run leaves the shared rings modified; an empty ring pair or
  a successful probe is not a hand-off proof. A future owner must reconcile
  the rings and baseline explicitly, otherwise a different mode is required.
- The MSS clock requests cannot be reused to enable `gfx3d_clk_src` or
  `gfx_mem_acc`.
- `w1RpmVote` must not be adapted into the PM8005 provider path. The GPU path
  needs one production RPM owner, one transport, and one `MxVoteManager`; the
  state machine must not instantiate a second reader or a second raw-mapping
  path.

## 3. New offline admission core

`CheeseburgerRpmOwnerCore.h` adds a pure policy gate. It performs no MMIO,
SPMI, RPM, or transport operation. Its `RpmOwnerEvidence` requires explicit
evidence for:

- production owner present;
- owner identity verified;
- global single-reader proved;
- global single-writer proved;
- the one transport bound to that owner;
- RX dispatch owned by that owner;
- rings quiescent;
- no W1 raw diagnostic selected;
- no W1 raw ring state left unreconciled;
- no other reader or writer present.

The zero-initialized evidence is default-deny. W1 selection or ring touch,
`RpmSingleReaderChannel`-only local claims, missing identity, missing transport
binding, missing RX dispatch, non-quiescent rings, and a second reader/writer
produce stable named blockers. `SupplyLeaseMachine` now carries this evidence
inside `PowerLeaseBaseline.rpm_owner` and checks it before invoking any provider
or `MxVoteManager` step. Existing mock tests use an explicit synthetic owner
helper; production callers cannot get through by zero-initializing the field.

The host regressions cover the owner gate itself and the combined power-lease
gates. They do not claim that a production owner exists.

## 4. Remaining blockers and next gate

There is still no production XNU RPM owner in the tree. The current state is:

- the main W1 raw diagnostic is protected by explicit boot arguments but is not
  a shared owner;
- `MxVoteManager` is an offline protocol/state machine and has no production
  transport binding;
- `PmicButtons` owns the shared SPMI controller, but no PM8005 S1
  `qcom,qpnp-regulator` provider is bound to it;
- no authoritative boot/reconciled `rwmx` active/sleep baseline has been
  provided;
- CPR4 calibration, mem-acc, `gfx3d_clk_src`, and GX GDSC owners remain missing.

The next real integration gate is therefore:

1. choose or create exactly one production RPM owner and prove global
   single-reader/single-writer ownership;
2. give that owner the one transport and RX dispatch path;
3. make `w1` raw RPM probes mutually exclusive with that owner, with no
   hand-off after ring mutation without explicit reconciliation;
4. provide the PM8005 S1 provider and authoritative software baselines;
5. only then allow a guarded, bounded, reversible hardware preflight.

Stop immediately on W1 selection or ring touch, a second reader/writer, owner
identity mismatch, missing or changed baseline, non-quiescent rings, unknown
or rejected MX state, rollback failure, or any unresolved retained resource.
Do not retry, open a second RPM channel, start Wi-Fi/MPSS, write PMIC/RPM, or
run a GPU experiment from this offline state.
