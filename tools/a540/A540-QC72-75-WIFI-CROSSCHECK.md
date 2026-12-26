# QC tile kernels and Wi-Fi shared-power boundary

Status: read-only cross-check. This file does not authorize device access, a
second RPM operation, a firmware load, a GPU submission, or any change to the
main UniXNU worktree.

## 1. QuartzCore #72-#75 remain explicitly unsupported

The 20G81 corpus still classifies these modules as unsupported at the AIR
frontend boundary, not as IR3 or assembler failures:

| Slot | Module | Stage | First failing phase |
| ---: | --- | --- | --- |
| 72 | `tile_downsample_1` | kernel | NIR / AIR translation |
| 73 | `tile_downsample_2` | kernel | NIR / AIR translation |
| 74 | `tile_downsample_4` | kernel | NIR / AIR translation |
| 75 | `tile_downsample_8` | kernel | NIR / AIR translation |

The pinned Hakios frontend reports an `imageblock` input and explains that the
current device profile supports at most Apple2, while these modules require
Apple4 tile-shader functionality (`supportsTileShaders`). The corpus therefore
reports reader `188/188`, NIR/IR3/assemble `184/188`; it must not be described
as `188/188` compiled.

`supportsTileShaders=false` is a planned capability setting, not a qualification
result. A future authorized runtime check must observe what the real Metal /
driver path does when that capability is false:

- whether CoreAnimation selects a non-tile fallback variant;
- whether pipeline creation fails explicitly;
- whether the failure is reported by the real 20G81 application path rather
  than only by the offline AIR frontend.

Until such a runtime observation exists, the offline rejection cannot prove
that 20G81 CoreAnimation avoids these modules or that a specific fallback will
run. Keep all four modules explicitly unsupported and do not infer a hardware
fallback from the host compiler error.

## 2. Mainline Wi-Fi X/Z/AA shared-power progress (read-only)

Inspected in the separate main worktree without modifying it:

- `cb9da7541cb8bace72459994010f068d5d69f34c`: X probe votes CX/MX levels
  (`vlvl=384`) through the already-opened RPM channel; each request is bounded,
  matched by `msg#`, error-checked and followed by queue drain. X alone does
  not enable clocks or reset MPSS.
- `4ada2c49ea76b3c2da619cefffcf23fdc6cdcd42`: Y stage adds CX/MX enable votes
  and the six MSM8998 MSS GCC branch/clock gates in the upstream
  `pil_mss_enable_clks` order.
- `cad846b8b923f388e4fa8e2ee62952a69012291c`: Z repeats Y, then sends four
  bounded XO/QDSS RPM proxy active/sleep votes (`msg_id` 5/6/7/8) and requires
  both queues to drain.
- `0e7ced777b27953040d1dcccca6a200ae2aebc1c`: AA stages the optional local
  MBA image at `0x94500000..0x94700000`, verifies the ELF/size and physical
  non-overlap, then follows the Q6v55 reset/self-auth register sequence and
  stops after PBL/MBA status. It explicitly records `modem=0` and does not load
  `MODEM.MDT`/segments.
- `298af0f255df07373ea12a15c08b8102b2633f65`: fixes the AA image-range null
  comparison before any hardware write.
- `fd1b5787ee793b1af88a3c9f29b402d1478eb4a7`: before Q6 reset it calls
  `cbScmAssignMba(0x94500000, 0x100000)` so the 1 MiB MBA/DP pool is assigned
  to the MSS VMID (`0x0f`, read/write) through the SCM mem-protect call
  (`0x1117`).
- `e086cb7fed9625212e8173cbf76e06d798fcb6a8`: current observed main HEAD.
  It reorders the Q6 bring-up to write restart/RMB image metadata before
  asserting Q6 reset, uses fixed `IODelay` timing for reset/XO/BHS/polls, and
  logs PBL/MBA transitions at bounded intervals. It still ends at
  `done mba=1 modem=0` and does not load modem firmware. These are code plus
  host-test changes in main; they are not an on-device qualification claim.

This is static read-only inspection. No phone, RPM, MMIO, firmware, main
worktree file, or Wi-Fi runtime state was touched by the GPU worktree.

## 3. Dependencies for a future first read-only ID probe

The next on-device step, if separately authorized, must be a read-only ID
probe. It may start only after all of these are true in the same prepared boot:

1. X/Y/Z are proven in the logs: CX and MX level/enable votes answered and
   matched; all six MSS clocks report on; XO and QDSS active/sleep proxy votes
   answered and drained. No retry or second RPM channel may be opened.
2. AA has reached `CB-AA n=4 done mba=1 modem=0`: PBL status is `1`, MBA status
   is `1` or `2`, and no timeout/error path was taken.
3. The MBA image is the approved local input: exact hash/size/ELF magic,
   staging range non-overlap, and `cbScmAssignMba` returned `0` (the SCM
   version/availability probe must be known). If the SCM call failed, stop.
4. The physical span and MMIO allowlist are precomputed from the pinned PVT1
   device tree and Q6v55/RMB layouts. The probe may read only explicitly
   listed ID/status registers and must use bounded lengths.
5. The user gives explicit on-device permission for this new probe. It must not
   boot Android, alter CPU defaults, touch Data, load MODEM firmware, enable
   Wi-Fi traffic, touch GPU registers, or issue another RPM request.

### Stop conditions (no retry, no write)

Stop immediately and report the first observed value if any of the following
happens:

- any prerequisite marker is absent, a queue is not drained, or a previous
  stage needed a retry/timeout;
- `cbScmAssignMba` is nonzero, SCM is unavailable, or the MBA range overlaps a
  live physical range;
- a physical map fails, the device returns a bus fault/panic, or a read has an
  unexpected length;
- a read returns an implausible sentinel (`0x00000000` or `0xffffffff` where an
  ID is expected) or an out-of-document value;
- a PBL/MBA/reset/power status is outside the pinned expected set;
- system stability regresses or another driver reports a conflict.

On any stop condition, do not issue a second read, do not retry the RPM path,
do not write reset/RMB/Q6 registers, and do not fall through to firmware load.

## 4. Do not conflate MPSS/Q6 with GPU PAS 13

The Wi-Fi probe above is the mobile subsystem path: PVT1 MSS, Q6v55,
PBL/MBA, RMB, the six MSS GCC clocks, and SCM mem-protect VMID `0x0f`.
The GPU path is separately documented as `qcom,kgsl-hyp` / PAS 13 /
`a540_zap`; its TrustZone/PIL ownership and stock reserved-region link remain
unresolved. MPSS/Q6 state, clocks, or SCM results must not be used as evidence
for GPU PAS 13 ownership, context-bank mapping, or a GPU power/reset sequence.
