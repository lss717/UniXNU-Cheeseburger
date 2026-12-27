# GPU-A2b.7: default-off five-row QFPROM/CPR4 fuse read-only probe

Status: default-off kernel adapter, minimal PVT1-derived ADT resource gate and
COM-to-validator bridge are implemented.  The once-authorized A2b.7 run was
executed and returned the five masked rows with `writes=0`; this remains a
read-only probe and not a write path.  The code-only preparation performed no
hardware execution; execution required explicit user authorization, and the
single authorized result is recorded in section 5.

## 1. Correction from the first A2b.7 package

The first A2b.7 package (`c9820de4`) embedded a payload ADT of 18,312 bytes with
`oneplus,cheeseburger` and `/chosen/unixnu-log`, but with no
`cpr4-ctrl@5061000`, no `qcom,cpr4-msm8998-v2-mmss-regulator` and no `soc/cpr`
strings.  The adapter looked up `/soc/cpr4-ctrl@5061000` on `gIODTPlane`, so it
would always skip with `reads=0`.  That old package is retained as the negative
gate-replay case and is not a valid A2b.7 test image.

The normal payload ADT intentionally does not copy the hardware `/soc` tree.
The corrected design adds one small `/chosen/unixnu-gpu-qfprom-a2b7` child for
the experimental image only, derived from the pinned PVT1 vendor DTB:

- `unixnu,schema = 1` (little-endian u32)
- `unixnu,board-id = "oneplus,cheeseburger"`
- `unixnu,source-path = "/soc/cpr4-ctrl@5061000"`
- `unixnu,source-compatible = "qcom,cpr4-msm8998-v2-mmss-regulator"`
- `unixnu,fuse-base = 0x00784000` (u32)
- `unixnu,fuse-size = 0x1000` (u32)
- `unixnu,fuse-rows = [39, 41, 65, 66, 100]` (five little-endian u32 cells)
- `unixnu,dtb-sha256 = 29a50c3e...f532255e1` (the pinned full vendor DTB hash)

The node deliberately has no `compatible` and no `device_type` property, so it
cannot trigger driver matching.  It is not a write path.  The generator
`scripts/a2b7-adt-resource.py derive` validates the vendor DTB hash, board ID
`[8,0,16859,24]`, chip `0x05040001`, CPR4 compatible, CPR4 control name and
`fuse_base`/size before emitting the description.  `inject` is used only for a
temporary experimental `board.toml` and must be restored after payload build.

## 2. Runtime gate and final payload replay

`CheeseburgerGpuA2B7Core.h` and `CheeseburgerGpuA2B7.h` retain the default-off
`cb-gpu-a2b7=1` gate, static `OnceGate`, exact `/chosen/unixnu-log` policy and
full mutual exclusion with `w1`, A1, A2a/A2a.1/A2a.2/A2a.3 and A2b/A2b.3/A2b.4.
Before mapping it now reads `/chosen/unixnu-gpu-qfprom-a2b7` and validates every
field above plus `unixnu,dtb-sha256`; a missing node or any mismatch is rejected
before MMIO.  It does not query `/soc/cpr4-ctrl@5061000` from the reduced ADT.

When mapping is allowed it maps only `0x00784000..0x00784fff` with
`kIOMapAnywhere | kIOMapReadOnly | kIOMapInhibitCache`, performs exactly five
64-bit reads at rows 39, 41, 65, 66 and 100, and releases the mapping.  There is
no loop, retry, poll, timeout, write, power vote, clock/reset change, PMIC/RPM
access, SMMU/PAS/ZAP access, firmware load, KGSL access or GPU service.  The
result still records `writes=0` and only decoded fields; no raw fuse rows are
logged.

`scripts/verify-cheeseburger-boot.py --a2b7-resource <resource.json>` now
replays the real final payload gate against the embedded ADT and command line.
It requires the resource node, exact root board/compatible, exact log policy,
clean `cb-gpu-a2b7=1` command line with no conflicting probe or `w1`, and
reports `a2b7_gate_replay.ok`.  The old `c9820de4` ADT fails with
`missing-resource-node`; the new image must pass before it is considered
testable.

## 3. COM bridge and validator boundary

The kernel adapter logs only decoded named fields, while
`cpr4_fuse_capture.py` normally takes raw rows plus an access proof.  The offline
bridge `tools/a540/cpr4_com_bridge.py` parses exactly one complete ordered
`CB-GA2B7` sequence (gate, board, resource, fuse, init, offset, aging, summary,
done), converts it to a `decoded_fields` capture and invokes
`qualify_capture()`.  It rejects truncation, duplicate stages, cross-boot
sequences, malformed radix (`0x...` in a decimal field, decimal in a hex field),
out-of-range values, inconsistent signed-magnitude UV/aging values, nonzero
writes and non-five reads.

The bridge never invents access proof.  A complete successful COM sequence
without a separately supplied external `--access-proof` remains
`status=blocked`, `accepted_for_model=false`, `model_input=null`, with a
`access-proof-missing` blocker.  Even an external proof cannot replace the
requirement that owner and XPU/TZ permission be independently reviewed.  The
bridge emits no raw 64-bit rows and does not use COM as proof of global
exclusivity.

## 4. 20G81 access-risk review and stopping boundary

The source audit records multiple AP consumers of the same fuse page in FDT #3:
the CPR4 and two CPRH consumers, CPU OSM `perfcl_efuse`, DP/HDMI
`qfprom_physical` mappings, and a QUSB page-local entry.  Seven are named
fuse/QFPROM/CPR consumers.  Linux reads the corrected page on the target, and
Hakios commit `63fc2b4633bac3af8e57dadab9f5a8d4cb940438` provides a sibling
`ml_io_map` reference for the same `0x784000` corrected window.  These are
evidence of precedent only, not MSM8998 XNU XPU/TZ or ownership proof.

Runtime limits remain explicit:

- one-shot `OnceGate` means this adapter runs once; it does not prove global
  hardware exclusivity, because boot firmware, TrustZone or another CPU context
  may still access the page concurrently;
- a successful `IOMemoryMap`/`IODeviceMemory` map does not prove that a
  volatile load will not produce an external abort;
- the already-authorized Android dmesg/Linux source remains the first-line
  read-only reference and shows no nonzero gfx offset log; the new probe is for
  the remaining masked 20G81 verification, not for writing fuses.

If an authorized run maps and reads, success only means the five named fields
were observed with `writes=0`; if a map/read faults, the CPU baseline image
must be restored and the probe must not retry.  It does not authorize CPR4
programming, PM8005 S1 target writes, shared MX voting, GX power/reset, SMMU,
PAS/ZAP, firmware or GPU execution.


## 5. Authorized single-run result (2026-12-27)

The corrected image (`e817702e9197e5e00baf177925ec4b2499a29c8048bb431e6db50f62da31c57d`, built from code commit
`6d1cfa85`) was booted exactly once with `fastboot -s 16149951 boot`; the boot
completed with `rc=0` in 4.426 s.  It performed no flash, erase, Data reset or retry.  The 300-second USB CDC capture produced 6,101 UXNL1 frames / 4,961,103
payload bytes with no reported USB sequence gap.

The complete probe sequence was observed:

```text
CB-GA2B7 stage=gate source=bootarg arg=1 result=open
CB-GA2B7 stage=board ok=1 result=ok
CB-GA2B7 stage=resource source=dtb-digest base=784000 size=1000 rows=5 result=ok
CB-GA2B7 stage=fuse rev=2 lim=0 force=0 result=ok
CB-GA2B7 stage=init raw=7/4/5/4
CB-GA2B7 stage=offset raw=0/0/0/0 uv=0/0/0/0
CB-GA2B7 stage=aging raw=00 diff=0
CB-GA2B7 stage=summary result=ok reads=5 writes=0 zero=1
CB-GA2B7 stage=done result=ok reads=5 writes=0
```

The bridge decoded the result and still left `model_input=null` with
`status=blocked` and `blockers=["access-proof-missing"]`; it did not infer or
fabricate XPU/TZ permission, owner proof or global exclusivity.  The four
offset fields are observationally zero, but the offline model is not promoted
to `offset_voltage_fuses_present=true` until an independently reviewed access
proof is supplied.

System stability during the capture: 4,230 contiguous heartbeat records
`HB=2..4231` all `stage=18 err=0`, last `cpu=on=8`, `ui=stg=11`,
`live=1/1/1080x1920`; `panic(`, `Kernel trap`, `Kernel data abort`,
`Undefined kernel` and `900E` are all zero.  `Data store mode=2` and
`NativeRamBlock: persistent state=0` were present.  The device remained
enumerated as Apple USB serial COM11 and `fastboot devices` was empty after the
capture.

Evidence archive (outside Git, raw logs are not committed):
`img/ab-runs/gpu-a2b7-qfprom-adt-6d1cfa85-20261227-1719/on-device-20261227-172605/`.
Compact masked evidence is `tools/a540/evidence/20g81-a2b7-on-device.json`.
