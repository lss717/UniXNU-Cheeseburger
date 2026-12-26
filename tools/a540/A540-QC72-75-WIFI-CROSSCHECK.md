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
- `e086cb7fed9625212e8173cbf76e06d798fcb6a8`: prior observed main
  revision.  It reorders the Q6 bring-up to write restart/RMB image metadata
  before asserting Q6 reset, uses fixed `IODelay` timing for reset/XO/BHS/polls,
  and logs PBL/MBA transitions at bounded intervals. It still ends at
  `done mba=1 modem=0` and does not load modem firmware.
- `cb910cfda53960cf2bf9017171cb2e7652a6fabb`: adds the CX load vote
  (`rwcx` key `ma=100`) before `swen` and shifts the proxy request message IDs;
  this remains the mobile-subsystem RPM path only.
- `0d1a9109a6a15cdc6f3e638720148abcb173bf0e`: current observed main HEAD.  It
  adds `w1=24` held-reset Q6 control mode; this is not a GPU power or PAS
  result.

These are code plus host-test changes in main; they are not an on-device
qualification claim.

This is static read-only inspection. No phone, RPM, MMIO, firmware, main
worktree file, or Wi-Fi runtime state was touched by the GPU worktree.

## 3. GPU-A1 independent board, power-domain and bus boundary

GPU-A1 is independent of the mobile-subsystem bring-up.  MPSS X/Y/Z, MBA,
PBL, Q6, `cbScmAssignMba`, the MSS VMID and the Wi-Fi RPM votes are **not**
prerequisites for GPU-A1 and must not be presented as evidence that the GPU is
powered.  The GPU-A1 diagnostic is compiled into the input component but is
default-off: it runs only with the explicit boot argument `cb-gpu-a1=1`, only
after the exact `/chosen/unixnu-log` triple `debug=1, serial=1, sinks=2`, and
only after the live ADT root reports the cheeseburger board identity
(`unixnu,board-id = "oneplus,cheeseburger"` and compatible strings
`oneplus,cheeseburger` and `qcom,msm8998`).  A wrong board, absent log node or
any non-exact policy stops before MMIO.

The fixed resource pin is the 20G81 PVT1 vendor DTB inventory, cross-checked
against LineageOS `9932c9e387c8e9a82f3ce57b2104216c3ae958bb`:

| Resource | Pinned value | Evidence and access rule |
| --- | --- | --- |
| GCC | `0x00100000 + 0x000b0000` | System-resident GCC; `gcc_gpu_cfg_ahb_clk` is documented as the clock for all GPUCC register access and is kept enabled by `clock-gcc-8998.c`. GCC is mapped read-only. |
| GCC GPU state | `+0x46040` BIMC_GFX, `+0x71004` GPU_CFG_AHB, `+0x71010` GPU_BIMC_GFX | `clock-local2.c`: bit 0 is branch enable and bits 31:28 are halt status (`0x0`/`0x2` on, `0x8` off). Only a clearly on `GPU_CFG_AHB` permits mapping GPUCC. |
| GPUCC / GFXCC | `0x05065000 + 0x00009000` | Both DT nodes share one window; the GPUCC supply is `vdd_dig = pm8998_s1_level` and the GFXCC supply is `vdd_gpucc = gfx_corner` with `vdd_mx = pm8998_s9_level`. A1 maps this window read-only only after the GCC bus gate. |
| GPUCC state | CXO CBCR `+0x1020`, GFX3D CMD_RCGR `+0x1070`, GFX3D CBCR `+0x1098` | `clock-gpu-8998.c`: `gpucc_cxo_clk` is the GPUCC root kept on and `gfx3d_clk_src`/`gpucc_gfx3d_clk` are the GX core root/branch. RCGR bit 31 is the root-off status (`clock-local2.c` `rcg_is_enabled`). |
| GPU CX/GX GDSC | CX `+0x1004` (`0x05066004`), GX `+0x1094` (`0x05066094`) | `gdsc.c`: bit 31 is power status, bit 0 is `SW_COLLAPSE`, bit 1 is `HW_CONTROL`. A1 treats bit 31 clear as off and bit 31 set with either control bit as unknown; only `bit31=1, bit0=0, bit1=0` is on. |
| KGSL core | `0x05000000 + 0x00040000` | Listed only to verify the fixed inventory and non-overlap with the `0x95600000 + 0x100000` no-map GPU reserved region. A1 **never maps or reads KGSL**; chip ID and KGSL registers remain A2. |
| Shared RPM | `/soc/qcom,rpm-smd` (`qcom,rpm-glink`) | Already shared/owned by the platform bring-up. A1 does not open, read or write RPM queues, SMEM, regulators or votes. Wi-Fi RPM success or failure cannot prove GPU power. |
| KGSL power sequence reference | `kgsl_pwrctrl.c` | Reference order is pwrrail (`vddcx` then `vdd`), core/interface clocks, bus/AXI, then the firmware `regulator_enable`; this is A2 context only. A1 only observes the allowed status bits. |
| GPU PAS / ZAP | `qcom,kgsl-hyp`, PAS `13`, `a540_zap` | TrustZone/PIL ownership and the vendor reserved-region link remain unresolved. A1 never maps SMMU, accesses `a540_zap`, loads firmware or calls SCM. |

A1's permitted read set is three GCC status words plus, only when
`GPU_CFG_AHB` is clearly on, five GPUCC status words.  It does not map KGSL,
SMMU, RPM, SMEM or firmware.  Its `CB-GA1` log records the stage, evidence
source, raw value or exact skip reason, and a final
`CB-GA1 stage=done ... writes=0 services=0` marker.  If the GCC bus gate or a
clock/power status is off or unknown, it stops without trying an alternative
read or timeout.  If all permitted state bits are on, the core result is still
explicitly `a1-deferred-a2`; no GPU core or chip ID read is performed.

## 4. Dependencies for a future first read-only Wi-Fi ID probe

The Wi-Fi probe is a separate mobile-subsystem path.  If separately
authorized, its first on-device probe may start only after all of these are
true in the same prepared boot:

1. X/Y/Z are proven in the logs: CX and MX level/enable votes answered and
   matched, including the `rwcx` load (`ma=100`) before `swen`; all six MSS
   clocks report on; XO and QDSS active/sleep proxy votes answered and drained.
   No retry or second RPM channel may be opened.
2. AA has reached `CB-AA n=4 done mba=1 modem=0` (or the later held-reset
   `w1=24` result): PBL status is `1`, MBA status is `1` or `2`, and no
   timeout/error path was taken.  Holding Q6 reset is only a control mode, not
   a GPU power or PAS result.
3. The MBA image is the approved local input: exact hash/size/ELF magic,
   staging range non-overlap, and `cbScmAssignMba` returned `0` (the SCM
   version/availability probe must be known).  If the SCM call failed, stop.
4. The physical span and MMIO allowlist are precomputed from the pinned PVT1
   device tree and Q6v55/RMB layouts.  The probe may read only explicitly
   listed ID/status registers and must use bounded lengths.
5. The user gives explicit on-device permission for this new probe.  It must
   not boot Android, alter CPU defaults, touch Data, load MODEM firmware, enable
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

## 5. Do not conflate MPSS/Q6 with GPU PAS 13

The Wi-Fi probe above is the mobile subsystem path: PVT1 MSS, Q6v55,
PBL/MBA, RMB, the six MSS GCC clocks, and SCM mem-protect VMID `0x0f`.
The GPU path is separately documented as `qcom,kgsl-hyp` / PAS 13 /
`a540_zap`; its TrustZone/PIL ownership and stock reserved-region link remain
unresolved.  MPSS/Q6 state, clocks, or SCM results must not be used as evidence
for GPU PAS 13 ownership, context-bank mapping, or a GPU power/reset sequence.
Likewise, the `vdd_dig`/GPUCC observation in section 3 does not authorize an
RPM vote or any A2 power sequence.
