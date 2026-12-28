# GPU-A2b.15: owner semantics, A2b.14 replay and read-only pre-write admission

Status: offline implementation and audit only. No new image, device run, RPM
operation, SPMI/PMIC write, voltage change, GX power action or production
write path was introduced. Review base: `d1f97036`.

## 1. Which ownership rule applies to this board?

The pinned source evidence is LineageOS `9932c9e3`
`drivers/spmi/spmi-pmic-arb.c` and the local board input is PVT1 FDT #3 from
`img/vendor-kernel.dtb` (SHA-256
`29a50c3ecf2edc92e3108d8fbf33f184779766d87b0796768729c39f532255e1`).
The FDT has `/soc/qcom,spmi@800f000` with `qcom,channel=0`, `qcom,ee=0`,
`qcom,reserved-chan=511`, and PM8005 SID 5 / regulator base `0x1400`, giving
PPID `0x514`.

The actual on-device version evidence is the A2b.14 COM line:

```text
t=156928351 CB-IN keys init arb=30000000 feat=3 ppid=8/c4/c5 apid=4/218/219 own=0/0/0 raw=0/81/81
```

Its `com.txt` SHA-256 is
`3bf72f4d0a1429856de6ae4a4a9d3365bdeda27c1bc9530e6e1979ae9034e600`.
The observed `0x30000000` selects `pmic_arb_v3` at lines 1298-1301
(`V3_MIN=0x30000000`, `V5_MIN=0x50000000`), with:

- `ppid_to_apid = pmic_arb_ppid_to_apid_v2`;
- `mode = pmic_arb_mode_v1_v3`;
- `offset = pmic_arb_offset_v2`;
- `channel_map_offset = pmic_arb_channel_map_offset_v2`.

That means the **v2/v3 `find_apid` path** at lines 912-916 applies:
`find_apid` reads the ownership table and assigns the same low-three-bit value
to both `write_owner` and `irq_owner`. For the observed ownership table value
`0x00000000`, `A2b14`'s `wr_ee=0` and `irq_ee=0` are therefore **derived
software fields**, not two independently observed register fields. The raw
observation is the ownership table value `0x00000000`; the aliasing is a
source-version derivation.

The different v5 path at lines 983-1004 does **not** apply: v5 uses map-word
bit 24 as `is_irq_owner`, reads ownership separately for `write_owner`, and
has duplicate-PPID IRQ-owner override rules. In addition, v3 mode is
`pmic_arb_mode_v1_v3` (lines 881-886), which returns `0600` without checking
the ownership field; the field must not be presented as proof of hardware
read/write enforcement. Independent read ownership remains unknown, and the
global owner/quiescence question is not answered by this table entry.

The historical A2b.14 evidence files are unchanged. A2b.15 records this
raw-versus-derived distinction in its own evidence file.

## 2. A2b.14 18-record replay and A2b.13 integration

`CheeseburgerGpuA2B15Core.h` contains a strict 18-record ordered replay state
machine (`gate-open`, `board-pass`, `isolation`, `map`, `ownership`,
`consumer-apids`, `consumer-owners`, `consumer-lanes`, `probe-lane-before`,
`identity`, `capture`, `probe-lane-after`, `cfg-set`, `cfg-uls`, `baseline`,
`evidence`, `writes`, `done`). Missing, reordered, or structurally invalid
records yield an invalid observation; no hardware state is changed.

The actual on-device records replay to the local facts:

- unique APID 1 / PPID `0x514` / SID 5 / peripheral `0x14`, raw owner `0`;
- FTS426 identity `0x1c/0x0a`, five capture reads, seven observer commands,
  baseline `0x02f0/752 mV`, mode `0x06`, enable `0x00`, ULS `0x0460`,
  step `0x81`, drift `0`, `pmicwr=0`, `provider_wr=0`, `wr_cb=0`;
- real `local_owner_verified=true` only for the local PmicButtons shared
  manager/mapping/identity scope. It is explicitly **not** a global RPM/SPMI
  exclusion proof.

The same inputs are passed through the A2b.13 contracts in the host regression:

- `Pm8005S1ProviderCore::arm()` receives the derived `Pm8005OwnerBinding` and
  observed baseline. With the real evidence it returns `BindingBlocked`
  because `external_consumer_state_known=false`; read/write/wait callbacks are
  all uncalled and `write_transactions=0`.
- `SupplyLeaseMachine` receives the observed `GpuSupplyInputs`, a zero/unknown
  RPM owner record and a blocked lease baseline. Its constructor remains
  `Blocked`, with zero provider calls, zero MX steps and zero transport
  submit/receive calls. With a synthetic complete supply and W1 selected, the
  lease is blocked by `rpm-w1-raw-diagnostic-selected` before any provider or
  transport call.

The actual observed software enable bit is `0x00`, and `w1=0` is observed.
Neither is promoted: `actual_rail_state_known=false`, `rpm_global_owner_proven=false`,
`rail_inferred_from_enable=false`, and `rpm_inferred_from_w1=false`.

## 3. S1 standalone versus GX power-up

### S1 standalone reversible candidate

The only resource being tested at this stage would be PM8005 S1
(`qcom,qpnp-regulator`, SPMI SID 5 / PPID `0x514`, enable-time 500 us,
516000..1088000 uV). Required evidence before any write:

1. local APID/PPID/EE0 mapping, FTS426 identity and clean shared lane
   (observed in A2b14);
2. stable new-boot baseline matching the A2b4 reference (observed);
3. **external consumer/quiescence proof** for every PM8005 S1 consumer,
   including any non-PmicButtons XNU, bootloader or secure-world state;
4. a fresh owner/config/lane reread at the write site, not an old boot record;
5. actual rail state from an approved measurement path; `enable=0` is only the
   COMMON2 software bit;
6. a single PmicButtons-owned production write callback and bounded rollback
   path (not wired in this branch).

The first missing evidence is **external consumer state**. It cannot be
obtained from A2b14's one APID mapping, `w1=0`, `enable=0`, known PmicButtons
consumer list, or A2b4 baseline equality. It needs an explicit owner audit of
PM8005 S1 users and a bootloader/TZ handoff statement; then a fresh pre-write
read and an actual rail observation.

### GX power-up after S1

The board chain remains PM8005 S1 -> CPR4 `gfx_corner` -> `gfx_mem_acc` ->
shared MX `rwmx/id0` through one RPM owner -> `gfx3d_clk_src` root clock ->
GX GDSC/reset/clamp with verified GDSCR wait state. S1 standalone does not
require these later resources, but GX power-up does. Current evidence fails
at all later layers:

- RPM global owner/single-reader/writer/transport/RX/quiescence and an
  authoritative MX active/sleep baseline are missing; a local W1 run or
  historical Wi-Fi ACK is not a baseline;
- no CPR4 controller owner, access-proofed calibration path, or calibrated
  PM8005 target exists; `660 mV` remains a model prediction;
- no `gfx_mem_acc` provider is present;
- no `gfx3d_clk_src` root-clock owner or GX GDSC/GDSCR wait-state owner is
  present.

In the existing `GpuSupplyInputs` replay, with only the observed local SPMI
owner marked ready, the first supply blocker is `pm8005-s1-provider-missing`
(the production write path is intentionally not wired). After that the known
order reaches `cpr4-controller-owner-missing`, then fuse/calibration,
mem-acc, shared MX/RPM, root clock and GDSC evidence. Separately, the RPM
owner assessment currently reports `rpm-production-owner-missing`; it is not
silently satisfied by W1 being absent.

## 4. Verification and evidence

- `tests/macos/cheeseburger_gpu_a2b15_core.cpp` covers version dispatch and
  v3/v5 owner semantics, the exact 18-record replay, owner change, baseline
  drift, external-consumer unknown, W1 selected/touched, fresh-reread
  mismatch, timeout/poisoned lane, real provider `arm` rejection with zero
  callbacks, real lease preflight blockage with zero provider/MX/transport
  calls and synthetic all-gates-satisfied provider arm with no writes.
- `tools/a540/a2b15_owner_prewrite_audit.py` verifies 31 LineageOS source
  facts, the PVT1 FDT facts, the actual A2b14 normalized records and the
  non-authorizing decision. Its output is
  `evidence/20g81-a2b15-owner-prewrite.json` (`runtime_write_permit=false`,
  `production_write_path=false`).

No new image is built because this stage adds no new device observation; the
next real step is to close the external-consumer/quiescence evidence gap for
PM8005 S1 or to establish the single RPM owner/transport for the later shared
MX dependency, with explicit authorization.

## 5. Regression result at `d8c1bf0f`

- Windows `tests/a540`: 254/254 passed; `tests/build/test_cheeseburger*.py`:
  107/107 passed; `compileall` and `git diff --check` passed.
- Windows MSVC `/std:c++17 /W4 /WX` A2b15 host regression passed.
- Mac independent worktree at the same commit: `scripts/build-cheeseburger-input.py`
  passed the `-Werror` arm64 object audit and host-core tests; `tests/a540`
  was 254 OK (4 external-input skips), `tests/build` was 107 OK (3 external-input
  skips), and the Mac worktree remained clean.
- No image was created and no device operation was performed for A2b.15.
