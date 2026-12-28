# GPU-A2b.30: same-boot capture/replay correlation (read-only preparation)

Status: offline implementation, real DarwinBoot/XNU host replay and static
wiring only. No boot image was built, no phone was touched, no MMIO/RPM/GPU/
SMMU/PMIC/clock/reset/firmware/Data/Wi-Fi/Bluetooth operation occurred.

## 1. Evidence audit: RPM handoff is not GPU ring ownership

The existing real-device logs and their limits are:

- A1/A2a/A2a.1/A2a.2/A2a.3 sampled bounded GPUCC/CX states. They show those
  readbacks in their own runs; they do not capture a same-boot RPM ownership
  record or a GPU-ring owner.
- A2b.1/A2b.14 sampled GX/PMIC configuration read-only. A2b.14 proved the local
  SPMI mapping/lane and FTS426 snapshot, not a global SPMI or RPM owner.
- A2b.23's accepted COM (`gpu-a2b23-handshake-511901b2-...`) shows real
  VERSION/OPEN peer ACKs, TX publication and IRQ doorbell writes. It is a
  queue-mutating handshake and it does not include A2b.26's ADT observation;
  it is not same-boot handoff or ownership evidence.
- A2b.26/A2b.27/A2b.28 established that XBL's `0x778000+0x8000` reservation and
  UEFI memory-map coverage do not identify the AP-side index writer. TZ has
  code references to `rpm`/`rpm_requests`, but that does not establish use of
  the active TX `0x200` / RX `0x900` FIFO pair.
- A2b.29 proved the offline real `board.toml` ADT -> DarwinBoot `AdtNode` /
  `WriteRpmObservation` -> XNU parser byte boundary. It did not run on a phone
  and its final assessment keeps both global gates false.

Two ownership questions must remain separate:

1. **RPM transport handoff**: whether a predecessor/firmware client released
   the AP-side RPM FIFO and is excluded from it. A2b.29 leaves
   `predecessor_handoff_proven=false` and
   `firmware_global_exclusion_proven=false`.
2. **GPU ring ownership**: whether one KGSL/driver owner is the sole writer of
   the selected GPU ring and can safely expose GPU power/clock/reset/SMMU/IRQ.
   None of the RPM evidence proves this. An empty GPU submit needs both the
   GPU/KGSL/SMMU/power prerequisites and a separate sole-owner proof.

The first read-only gap that can be closed without touching any power domain
or ring is: **can the DarwinBoot capture and the XNU replay be tied to one
boot without relying on a static device tree, an empty queue, or a missing
second writer?** A2b.26 had only an untagged 184-byte memory-map record, so a
matching-looking record from another boot could not be excluded by the XNU
consumer alone.

## 2. A2b.30 implementation

A2b.30 keeps the existing 184-byte `/chosen/unixnu,rpm-boot-observation-v1`
slot and the A2b.26/v1 wire bytes unchanged. For the new experiment it writes a
version-2 interpretation of the same 184-byte record:

- same header, status, target and three memory-map match entries (max 3);
- bytes `148..155`: a per-capture `boot_tag` derived from UEFI `GetTime`,
  `GetMemoryMap` key/version/descriptor stride/count and image base;
- bytes `156..159`: tag flags (zero required for acceptance);
- bytes `160..179`: reserved zero;
- byte `180..183`: CRC32 over the first 180 bytes.

The tag is a correlation token, not an ownership credential or cryptographic
proof. It is used only to reject missing, mismatched, duplicate or cross-boot
log pairs.

Wiring:

- `drivers/DarwinBoot/DarwinBootPkg/Driver/RpmObservation.h`:
  - keeps v1 `RpmObservationEncode`/`RpmObservationGate` unchanged for
    `cb-gpu-a2b26=1 w1=0`;
  - adds v2 `RpmObservationEncodeCorrelated`, `RpmObservationBootTag`,
    `RpmCorrelationGate` for `cb-gpu-a2b30=1 w1=0`;
  - both gates reject other GPU probes and duplicate/partial tokens.
- `drivers/DarwinBoot/DarwinBootPkg/Driver/DarwinBoot.c`:
  - after the final `GetMemoryMap` and before `ExitBootServices`, the
    `cb-gpu-a2b30` branch computes the tag, writes the v2 record, and prints
    only `taglo/taghi/crc/matches/flags` when debug output is enabled;
  - no new memory mapping, no RPM access and no hardware write.
- `drivers/CheeseburgerInput/CheeseburgerGpuA2B30Core.h`:
  - parses/validates only version-2 records;
  - rejects missing/truncated/bad-magic/bad-version/bad-size/bad-CRC/overflow/
    non-exact/bad-tag records;
  - `assessLogCorrelation()` requires one capture line and one replay line in
    the same log set with matching tag and CRC, and always returns
    `ownership_proven=false`.
- `drivers/CheeseburgerInput/CheeseburgerGpuA2B30.h`:
  - default off, exact `cb-gpu-a2b30=1` and `w1=0`, one-shot, strict
    debug/serial/board checks, mutually exclusive with every other GPU probe;
  - reads only `/chosen/unixnu-log`, `/` identity and
    `/chosen/unixnu,rpm-boot-observation-v1`; it has no `IODeviceMemory`,
    `readMmio`, `writeMmio`, `IOSleep`, `gBS` or `gRT` path.

## 3. Offline replay and negative cases

`tools/a540/a2b30_same_boot_audit.py` builds the ADT from the real
`devices/cheeseburger/board.toml`, extracts the actual DarwinBoot `AdtNode` and
correlation writer, invokes it twice with distinct deterministic capture tags,
and runs the actual XNU A2b30 parser on each resulting record.

Verified in the generated evidence:

- real writer/parser agree on `tag`, `crc`, descriptor count, one exact match
  and `cover=1`;
- distinct capture scenes get distinct tags;
- zero placeholder -> `bad-magic`; flipped CRC -> `bad-crc`;
- same-boot capture + replay lines -> `same_boot_log_matched=true`;
- capture from scene B + replay from scene A -> cross-boot tag mismatch;
- missing replay line -> rejected;
- duplicate capture lines from two scenes -> `multiple-boot-lines` rejected;
- replay conflict (`result=rejected`) -> `state-conflict` rejected;
- in every case `ownership_proven=false`, `rpm_handoff_proven=false`,
  `gpu_ring_ownership_proven=false`.

Evidence: `tools/a540/evidence/20g81-a2b30-same-boot-correlation.json`.
A2b.26/A2b.27/A2b.29 evidence were regenerated only to keep source hashes
consistent with the new helper/writer functions; their ownership verdicts are
unchanged.

## 4. Next minimal read-only on-device experiment

This is the only experiment proposed here; it does not enable, vote, write a
register, configure SMMU or submit GPU work.

- Proposed switch: `cb-gpu-a2b30=1 w1=0` with the existing debug/serial image
  settings (`debug=true`, `serial=true`), CPU desktop and existing addon/Data
  configuration unchanged. Do not combine with any other `cb-gpu-*` or `w1`
  probe.
- Expected DarwinBoot line (one line, same capture):
  `DARWINBOOT: rpm correlation taglo=<8hex> taghi=<8hex> crc=<8hex> matches=1 flags=0`
- Expected XNU lines (one line family):
  `CB-GA2B30 gate=run requested=1 w1p=1 w1=0 other=0`
  `CB-GA2B30 corr result=ok ver=2 taglo=<same> taghi=<same> crc=<same> desc=<n> matches=1 overflow=0 exact=1 cover=1 flags=0`
  `CB-GA2B30 assess capture=1 exact=1 cover=1 sameboot=unverified owner=0 pred=0 global=0 blocker=ownership-not-proven`
  `CB-GA2B30 done result=observed fdt=1 mmio=0 writes=0 vote=0`
- Success: exactly one DarwinBoot line and one XNU `corr result=ok` line in the
  same captured boot, matching `taglo/taghi` and `crc`, `matches=1`,
  `exact=1`, `cover=1`, `overflow=0`, and `done result=observed`.
- Stop conditions: missing/rejected/corrupt/placeholder record, any tag or CRC
  mismatch, duplicate lines from multiple boots, `w1!=0`/sibling probe/conflict
  gate, wrong board, or any line showing MMIO/write/vote activity. A stop does
  not authorize a retry or any power/ring operation.
- The single question this experiment can answer: **did the same boot's
  DarwinBoot ADT capture reach XNU intact, with the exact active RPM msgram
  range and one matching correlation token?** It cannot answer predecessor
  release, firmware exclusion, RPM ownership or GPU ring ownership.

From the offline side this is now ready to request a separately authorized
read-only test image build/run. No image is built in this round, and this
evidence does not reopen either A2b.26 global gate or authorize an empty GPU
submit.
