# Cheeseburger Wi-Fi offline bring-up

Run python scripts/cheeseburger_wifi_audit.py <vendor-kernel.dtb> <stock-OTA.zip> <run-directory>
with fdt and pyfatfs installed. The run must contain payload-kernel.macho and payload-adt.bin.
Only the known PVT1 reference tree and XML prelink format are supported.

## W0 inventory (b77f0832)

- Hardware reference: SMEM at 0x86000000 (2 MiB), MPSS GLINK SPI 452, mask 0x8000.
  IPCRTR uses fragmented data, link 1, transport version 1. ICNSS SPI indices
  413–418 and 420–425 are not contiguous. These are reference values, not live mappings.
- Firmware in stock NON-HLOS: MBA.MBN, MODEM.MDT and WLANMDSP.MBN.
  Board data, calibration source, physical carveouts and live ownership remain unverified.
- System: 40 unique prelink IDs, no standalone IO80211Family, AppleBCMWLANCore
  or IONetworkingFamily entries. IO80211APIUserClient strings alone do not prove service
  registration. Verify built-ins, wifid and matching at runtime before selecting a bridge.
- No icnss/glink/smem/wlfw/wlan/wifi string hits in this ADT. Check actual reserved
  ranges and IPC ownership before mapping anything.

## W1 offline

Compile tests/discovery.c, tests/ipcrtr_replay.c, tests/glink_replay.c and
tests/qmi_register.c as C11 with -Wall -Wextra -Werror and run all four. Supply
only reassembled QRTR control messages to wlfw_observe after verifying the
transport format. Initialize one zeroed peer per remote and instance. Clear it
on remote restart or channel loss with wlfw_transport_reset(); do not infer loss
from timeouts or stale packets. tests/ipcrtr_replay.c exercises complete 32-byte
IPCRTR v1 headers plus 20-byte NEW_SERVER/REMOVE_SERVER control payloads only.
tests/glink_replay.c places the MPSS SMEM-native 16-byte data-fragment header,
payload and 8-byte FIFO padding below that decoder and feeds only complete
packets into wlfw_observe_ipcrtr_v1. tests/qmi_register.c runs the first host
WLFW v01 IND_REGISTER transaction over that path and stops before MSA_MEM_INFO.
These are host replay tests only: no GLINK MMIO/FIFO, QMI transport, firmware
readiness or network interface is present.
tests/build/test_cheeseburger_wlfw_host_replay.py compiles and runs all four C
tests when a host compiler (CC, PATH or the local Zig tree) is available.

## Post-frame probe and network A/B test (618ee114)

Use w1=1 on the diagnostic branch. Sample 0 follows HID startup. Sample 1
waits up to 300 s for a nonzero display peak. Samples 2–4 follow at 20 s
intervals. Only interpret peak > 0 as observed nonblack output. Compare
SpringBoard, configd and wifid PID snapshots with the HID control and
network metaclasses. A missing PID only describes that snapshot.

Build the control normally. For the second build append only
com.apple.iokit.IONetworkingFamily to kernel.prelink.roots_append or add
--root com.apple.iokit.IONetworkingFamily to the same emit_prelink.py invocation
with a separate output and pass that file via build payload --kernel.
Verify the prelink ID delta is exactly this one bundle (40 to 41).
Do not enable Wi-Fi hardware for this comparison.

The 20G81 stock IO80211Family closure additionally needs corecapture,
IOSkywalkFamily, IOTimeSyncFamily and mDNSOffloadUserClient-Embedded.
Separate prelink attempts for IOSkywalkFamily, IOTimeSyncFamily and
IO80211Family all stopped at _kern_packet_set_fpd_command. Check the
XNU source and ABI before linking. Do not substitute a no-op.

## C image (experimental, no radio enable)

20G81 stock uses offsets 0xd0 and 0xd4 for FPD. Local packet_kern.o DWARF
places pkt_bufs_max, pkt_bufs_cnt and pkt_chain_count at 0xd0, 0xd2 and
0xd4. Never write the stock offsets directly. The experimental patch appends
private sequence and flag fields and clears them on KPKT_INIT. This changes
the kernel packet size. Consumers, inline accesses and copy paths still need
runtime qualification. No FPD transfer semantics beyond the setters are claimed.

Run scripts/cheeseburger_wifi_bindings.py with the unstripped XNU executable
and stock decompressed kernelcache. Empty per-module maps mean the selected
relocations resolve, not ABI equivalence. C has 46 prelink entries. Compare
against B, check first frame, daemon PIDs, controller metaclasses and panics.
Roll back to B on regression. No Broadcom hardware driver is requested.

## D diagnostic image (w1=2 only)

Use the same C image roots, COM settings and default Data seed. w1=1 stays
observation-only. At sample 1 with a nonzero destination peak, record all
six bundle states, then request loads in dependency order. No radio is powered
by this probe. No load is attempted if the first-frame wait times out with
zero peak. Samples 2–4 only recheck state and class matches.

CB-WD state is hexadecimal. Bits 1, 2, 4 and 8 mean found, prelinked, loaded
and started respectively. An already loaded and started module is skipped.
Missing bundle, nonzero rc or an unloaded post-state stops the chain.
For a failure, preserve the last load line and rc before changing the image.
A registered controller class does not establish a device instance or a link.
Compare CB-W1 meta and service with C, plus SpringBoard, wifid and configd.
Use C to recover from a load-time regression.

## E image (w1=3 only, read-only SMEM inventory)

Keep D loading behavior. At samples 2, 3 and 4 after nonblack output, map the
2 MiB SMEM reservation at 0x86000000 read-only and uncached, then release it.
The vendor PVT1 DTB and MSM8998 PlatformMemoryMapLib agree on this range.
No writes, spinlocks, mailbox interrupts, FIFO contents or remote boots.
A successful map is not proof that every region is accessible to this CPU.
On a fault after CB-WE mapped, stop and revert to D. Do not retry blindly.

CB-WE rc 0 means the uncached APPS/MPSS item walk passed. Values 1..9 mean
missing TOC, invalid TOC, no APPS/MPSS partition, invalid range, invalid
partition header, invalid item, changing boundaries, invalid descriptor,
or index outside FIFO. Only interpret mask on rc 0. Mask bits 1, 2, 4
identify descriptor 478, TX FIFO 479 and RX FIFO 480. Each index pair is
tail/head. A nonzero mask can be stale. A zero mask cannot rule out cached
items or other transports. This is not a WLFW service discovery result.

Reference layouts:
- https://github.com/torvalds/linux/blob/master/drivers/soc/qcom/smem.c
- https://github.com/torvalds/linux/blob/master/drivers/rpmsg/qcom_glink_smem.c

## F image (w1=4 only)

Repeat the E snapshots with the cached partition walk enabled. Cache headers
are read backwards using the partition cacheline, with bounds checked before
every decrement. CB-WE mask now covers both lists. CB-WF cached is the cached
subset. rc=10 means cached geometry or item validation failed. Ignore all
partial observations on errors. Do not infer absence from a malformed list.

CB-WF peer bits 1 and 2 identify APPS->MPSS item 428 and MPSS->APPS item 435.
valid bits indicate magic, endpoint direction and version 1 only. ap/mp are
the observed header versions. Static headers can survive a reset. Neither
presence nor absence proves current MSS liveness. No SMP2P entries are read.

The vendor transport allocates descriptor 478 and FIFO 479 locally. It looks
up peer FIFO 480. Do not equate a missing local allocation with a dead modem.
Before any allocation, verify remote boot state, spinlock ownership, cache
coherency and the transport handshake independently.

- https://github.com/LineageOS/android_kernel_oneplus_msm8998/blob/9932c9e387c8e9a82f3ce57b2104216c3ae958bb/drivers/soc/qcom/glink_smem_native_xprt.c#L2435-L2455
- https://github.com/LineageOS/android_kernel_oneplus_msm8998/blob/9932c9e387c8e9a82f3ce57b2104216c3ae958bb/drivers/soc/qcom/smp2p.c#L419-L423

## G diagnostic (w1=5)

Stock 20G81 PreferencesUI.framework Settings.plist and Settings-EDU.plist
gate WIFI (WiFiSettings, APNetworksController) on requiredCapabilities
[wifi]. The bundle exists. F showed IO80211 classes without matching active
services. Check the live capability answer before changing menu visibility.
A Preferences PID only confirms process presence.

After first frame, samples 2–4 log CB-WG before reading GCC MSS restart
at 0x179000 and then report bit 0. No register writes or firmware loading.
A cleared reset bit alone cannot establish firmware or transport readiness.
If the read faults, return to F and check the mapping before repeating.

## H diagnostic (w1=6)

G found no APPS/MPSS items. Both Linux and the OnePlus vendor driver
allocate their own descriptor and TX FIFO. An empty partition alone cannot
diagnose a failed modem. H keeps G and estimates a fresh uncached descriptor
(32 bytes) and TX FIFO (16 KiB), plus two 16-byte headers. No actual allocation.

Read CB-WH after CB-WE mapping for samples 2–4. fit is decimal:
0 space fits, 1 invalid layout, 2 overlapping partition, 3 existing GLINK
item (inspect before reuse), 4 insufficient space, 5 changing snapshot.
Other fields are hex. start/limit are partition-relative, desc/tx are
SMEM-relative data offsets. Only use offsets on fit=0 with matching CB-WE
rc=0. Compare all snapshots. An unchanged layout cannot establish ownership.

PVT1 DTB: qcom,ipc-spinlock-sfpb at 0x1f40000, span 0x8000, 8 locks.
Mainline references TCSR mutex 3 for SMEM. Verify actual lock mapping,
APPS owner convention, timeout and barriers before implementing allocation.
Also confirm XNU exclusion and remote readiness independently. Do not touch
lock registers, trigger interrupts, reset MSS or write SMEM in H.

- https://github.com/LineageOS/android_kernel_oneplus_msm8998/blob/9932c9e387c8e9a82f3ce57b2104216c3ae958bb/drivers/soc/qcom/glink_smem_native_xprt.c#L2303-L2321
- https://github.com/torvalds/linux/blob/master/arch/arm64/boot/dts/qcom/msm8998.dtsi#L400

## I diagnostic (w1=7)

H returned fit=1 before calculating need at all three samples. Its
partition-relative start=0x20 and limit=0x94000 passed the local size checks.
I retains those constraints. When inspection succeeds and estimation reaches
the table, CB-WI logs each directory entry without following its offset.
Use decimal n (sample), i (zero-based entry), row, and hex off, len, hosts.
The host pair is packed as low and high 16-bit IDs.

| row | interpretation |
|---|---|
| 0 | zero length |
| 1 | other non-intersecting range |
| 2 | exact target |
| 3 | outside 2 MiB SMEM |
| 4 | inside SMEM but touches final 4 KiB TOC |
| 5 | target range with reversed host order |
| 6 | target range with different hosts |
| 7 | other range intersecting target |
| 8 | repeated exact match during estimation |

Use the first failing row and compare all three samples with CB-WH/WE.
The initial inspector can reject duplicate APPS/MPSS entries before this
trace runs. If row 4 appears, check whether firmware describes a reserved
directory region before considering a narrower range rule. Never allocate
over the directory. H and I do not write shared memory or notify the modem.

## J diagnostic (w1=8)

Only entry zero with offset 0x1ff000, size 0x1000 and hosts 0xffffffff
may describe the reserved TOC (row 9). Keep checking entry 11 even though
its hosts field matches. No candidate allocation may use TOC space.
The shared fixture from all three I samples reproduces fit=1 in I mode
and fit=0 in J mode. Expected offsets relative to SMEM are desc=0xf3030,
tx=0xf3060 and exclusive end=0xf7060, spare=0x8ffa0. CB-WJ dry=1 only
reports arithmetic. Verify all three samples before drawing conclusions.

Linux uses APPS owner 1 with write/readback and an ownership check before
unlock (drivers/hwspinlock/qcom_hwspinlock.c). The board DTS declares RAM
including reserved holes. Confirm the live DarwinBoot window and exclusions
and the platform lock mapping before any write. No lock or SMEM writes in J.

## K diagnostic (w1=9)

Check 512 4 KiB pages at 0x86000000 against the running pmap span,
pmap_valid_page and pmap_page_is_excluded before mapping SMEM. Reject
managed or unclassified pages. Outside plus excluded must equal 512.
This checks XNU allocator coverage only, not remote firmware ownership.

Only sample 4 with the J empty partition geometry and a passing estimate
may try TCSR mutex 3 at 0x01f43000. This mode writes the mutex register,
never SMEM. It makes one immediate attempt with zero wait and no retries.
A CPU bus fault or stalled MMIO is not covered by a software timeout.
Do not run alongside another local mutex-3 client. The hardware owner ID
identifies APPS, not an individual thread. No allocation or logging is
performed while holding the lock.

CB-WK lock results (decimal): 0 already busy, 1 claim lost, 2 owner
changed, 3 release observed, 4 still owned by APPS. A clean test reads
before=0 claim=1 confirm=1 after=0. A different final nonzero owner may
have acquired immediately. Never force unlock. On fault or stuck owner,
stop and revert to J after a full restart. Missing lock output is not a pass.
Do not infer GLINK negotiation or WLFW readiness from this test.

- https://github.com/torvalds/linux/blob/v6.12/arch/arm64/boot/dts/qcom/msm8998.dtsi#L399
- https://github.com/torvalds/linux/blob/v6.12/arch/arm64/boot/dts/qcom/msm8998.dtsi#L1002-L1004
- https://github.com/torvalds/linux/blob/v6.12/drivers/hwspinlock/qcom_hwspinlock.c#L17-L62
- https://github.com/torvalds/linux/blob/v6.12/drivers/hwspinlock/qcom_hwspinlock.c#L126-L133

## L diagnostic (w1=10)

This mode writes volatile APPS/MPSS SMEM. Use K for a mutex-only control.
At sample 3 only, require K page checks and J fit, map five uncached
pages at 0x860f3000 and try mutex 3 once. Revalidate the empty partition
under lock. Prepare item 478 (32-byte descriptor) and 479 (16 KiB TX).
Verify headers and indices, recheck owner and cursors, then publish both
with a single uncached cursor advance to 0x4060 after a barrier.
Do not write RX item 480, send packets, ring the doorbell or reset MSS.

CB-WJ dry=1 and CB-WE for sample 3 describe the pre-write snapshot.
CB-WL is read back after the release attempt. Publish codes are 0 skipped,
1 stale geometry, 2 owner changed, 3 staging verification failed, 4 cursor
committed, 5 cursor readback failed. Unpublished staging bytes can remain.
Require CB-WK lock=3, publish=4, check=0, mask=3, end=4060, sizes=32/16384/0.
At sample 4 expect CB-WH fit=3 (existing) and CB-WE mask=3. Inspect additional
remote items separately. No peer activity without an interrupt is inconclusive.
A write mapping does not guarantee hardware write permission. Stop on a fault
or uncertain ownership. Do not rewind the cursor or force unlock. Fully restart
and use J for read-only inspection before further experiments.

- https://github.com/LineageOS/android_kernel_oneplus_msm8998/blob/9932c9e387c8e9a82f3ce57b2104216c3ae958bb/include/soc/qcom/smem.h#L161-L163
- https://github.com/torvalds/linux/blob/master/drivers/soc/qcom/smem.c#L433-L450

## M diagnostic (w1=11)

Sample 3 requires a fresh L publication and clean mutex release. Existing
queues are never reused. Send one little-endian VERSION (0, 1, features 0),
publish TX head 8 after the payload barrier, read back, then write mask
0x8000 once to PVT1 MPSS IPC register 0x17911008. No interrupt registration,
retry loop, RX consumption or channel opening. A bus fault is possible on
first IPC access. Stop and revert to J on fault. Do not force a modem reset.

CB-WM send=0 means guard failed, 1 payload mismatch, 2 head mismatch,
3 notification write completed locally. At sample 4 (~20 seconds later)
compare TX tail/head and mask. TX 8/8 indicates consumption. Bit 4 of the
mask (value 4) indicates RX FIFO presence. Only a bounded, aligned first
frame in an uncached RX FIFO at tail 0 is decoded. With versionFrame=1,
cmd=0 is a peer offer, cmd=1 ver=1 features=0 is a matching ACK candidate.
Correlate with send=3. No frame is inconclusive. M cannot complete two-way
negotiation and does not establish Wi-Fi service readiness.

- https://github.com/LineageOS/android_kernel_oneplus_msm8998/blob/9932c9e387c8e9a82f3ce57b2104216c3ae958bb/drivers/soc/qcom/glink_smem_native_xprt.c#L250-L265
- https://github.com/LineageOS/android_kernel_oneplus_msm8998/blob/9932c9e387c8e9a82f3ce57b2104216c3ae958bb/drivers/soc/qcom/glink_smem_native_xprt.c#L1179-L1203

## N diagnostic (w1=12)

M wrote a local notification but the TX tail did not move. N never takes
the SMEM lock, publishes queues, sends IPC or resets the modem. Samples
2–4 read GCC only (cfg, mnoc, snoc and q6axi are raw hex CBCR words).
Do not infer MPSS execution from clock enable or a cleared restart bit.
Avoid direct RMB/Q6 reads until the power domain is verified. On a fault
following CB-WN before, stop and use J as the control.

PVT1 phandles 141/144 resolve to modem [0x8d000000,0x94000000) and
MBA [0x94500000,0x94700000) using reg, 4 MiB above both node suffixes.
Both fit in the edk2-msm8998-563bfa6d PIL_REGION starting at 0x8ab00000.
firmwareSpanOutside=1 checks only disjointness from the live XNU span.
It does not establish access rights, image loading or authentication.

Item 435, inbound slave-kernel, maps bit 0 to fatal and bit 1 to ready
via PVT1 phandle 142. CB-WN slave=3 alone makes those bits meaningful.
0 absent, 1 unsupported or malformed, 2 no named entry, 4 unstable.
If ready is observed, prioritize transport and IRQ routing. Otherwise
audit the remote boot provider and dependencies before attempting any
firmware action. Absence of an inbound entry alone is inconclusive.

- https://github.com/torvalds/linux/blob/master/drivers/clk/qcom/gcc-msm8998.c#L1212-L1256
- https://github.com/torvalds/linux/blob/master/drivers/soc/qcom/smp2p.c#L65-L76
- https://github.com/LineageOS/android_kernel_oneplus_msm8998/blob/9932c9e387c8e9a82f3ce57b2104216c3ae958bb/include/soc/qcom/smem.h#L145-L146

## O diagnostic (w1=13)

Compare N signals before and after the first nonblack frame without any
SMEM publication or IRQ writes. CB-WO n=0 starts at the HID worker, not
at power-on. While waiting, 1010, 1030, 1060, 1090 and 1120 identify loop
iterations at roughly 10, 30, 60, 90 and 120 seconds. n=1 marks the first
frame or wait timeout (check peak). n=2..4 are 20 seconds apart. Use the
matching CB-WN and CB-WE lines. A missing entry is not a low ready signal.
A constant snapshot cannot exclude activity before the worker or between
samples. No direct reads from the modem power domain.

LineageOS calls pil_boot in modem_powerup. The local DarwinBoot MPSS
region handling alone does not load firmware. Check the boot provider
and signed image supply before changing clock votes or resetting MSS.

- https://github.com/LineageOS/android_kernel_oneplus_msm8998/blob/9932c9e387c8e9a82f3ce57b2104216c3ae958bb/drivers/soc/qcom/pil-q6v5-mss.c#L119-L134

## P offline firmware audit

Run the command at the top of this file with the verified PVT1 DTB, OnePlus 5
Hydrogen OTA 065 and the O run directory. Save stdout outside Git as JSON.
Only metadata and hashes are emitted. No firmware is installed or executed.

The modem and MBA memory-region phandles select reg values, not node names.
MODEM.B00 + B01 reproduce MODEM.MDT. Of 28 PT_LOAD entries, 25 have exact
payload files and 15, 19 and 29 are zero-fill. The memory span is
[0x8d000000,0x94000000). Preserve relocation flags and validate again
against the live target before loading. MBA.MBN fits the 2 MiB staging area
but its internal ELF addresses are distinct from staging. WLANMDSP.MBN
addresses are also image metadata, not permission to write physical memory.
This audit does not verify signatures, grant access or establish MPSS readiness.

### Q — single outbound SMP2P probe (w1=14)

At sample 2 after a frame has been observed, try mutex 3 once. Only an
empty K-layout APPS/MPSS partition qualifies. Publish item 428 with a
340-byte [SMP2P v1](https://github.com/torvalds/linux/blob/master/drivers/soc/qcom/smp2p.c)
payload, one master-kernel entry, zero value and no negotiated features.
Verify the body before advancing the cursor to 0x188. After a clean unlock
and successful reparse, ring the PVT1 SMP2P doorbell once (0x17911008,
mask 0x4000). No GLINK publication, firmware load or reset in this mode.

Look for CB-WQ publish=4, eligible=1 and notified=1. These only establish
local publication and notification. Use subsequent CB-WN samples to check
item 435 and slave-kernel bit 1 (ready) and bit 0 (fatal). If absent, check
MPSS startup prerequisites before trying higher-level Wi-Fi services.
An occupied partition or missed sample is a skipped test, not a peer timeout.

### S — RPM transport prerequisite (w1=15)

PVT1 qcom,mss@4080000 references pm8998_s1_level (CX) and
pm8998_s9_level (MX). Both request level 384, not 384 microvolts.
The rpm-smd node uses qcom,rpm-glink and rpm_requests. Its RPM transport
is distinct from MPSS SMEM. Proxy clocks are xo, qdss_clk and mem_clk.
Active clocks are iface_clk, bus_clk, gpll0_mss_clk, snoc_axi_clk and
mnoc_axi_clk. ICNSS has separate supplies. Do not infer their state here.

At sample 2 after a visible frame, read the last 256 bytes of the RPM
message RAM (0x778000 + 0x7000 - 256) once. No FIFO, index, interrupt,
clock, power, reset or SMEM writes by this probe. Keep R's RAM-only Data
setting for this test. If CB-WS before-toc appears without a result, check
for a mapping/access fault and return to R. Do not retry blindly.
CB-WS rc=0 means two plausible disjoint queue ranges, not an open channel.
Codes 1..6 indicate magic, count, geometry, duplicate, missing or overlap.
Only after validation should a separate test inspect queue indices.
The parser follows [Linux RPM GLINK](https://github.com/torvalds/linux/blob/master/drivers/rpmsg/qcom_glink_rpm.c)
with extra conservative bounds for indices and the directory.

### T — RPM queue indices (w1=16)

Use RAM-only Data as in R. At samples 2, 3 and 4 (20 s apart after a
nonblack frame), repeat the S directory check. Only S geometry qualifies:
TX 0x200, RX 0x900, each 0x6f8 bytes. Read each tail/head pair twice,
without touching queue contents or writing indices. CB-WT prints the first
pair in hex and pending bytes in decimal. Interpret pending only with rc=0.
rc=1 means the pair changed between reads. rc=2 means outside the ring or
not 8-byte aligned. Stop before any active test on unexpected geometry or
invalid indices. A zero delta can also miss intervening traffic or wrap.

A moving TX tail or RX head suggests peer activity. Static nonzero values
could be bootloader residue. Neither establishes a named channel. Before
issuing RPM requests, identify queue ownership, protocol version and both
directions of OPEN/OPEN_ACK for rpm_requests with matching channel IDs.
Do not reset a live queue or assume pending data belongs to this driver.
See [Linux GLINK native](https://github.com/torvalds/linux/blob/master/drivers/rpmsg/qcom_glink_native.c).

## U — single RPM GLINK version exchange (w1=17)

The stock OnePlus 5 PVT1 DTB describes the RPM transport at
`/soc/qcom,glink-rpm-native-xprt-rpm@778000` with reg
`<0x778000 0x7000>, <0x17911008 0x4>`, reg-names `msgram` and
`irq-reg-base`, `qcom,irq-mask = <0x1>`, interrupt SPI 168 and label `rpm`.
That matches the upstream MSM8998 RPM GLINK node and APCS GLB channel 0.
The mainline Linux `qcom_glink_rpm` driver parses the same 256-byte TOC and
PVT1 queue geometry used by S/T, sends one VERSION (cmd 0, version 1,
features 0) and rings the APCS GLB bit. The downstream LineageOS transport
supports version 1 with the tracer-packet feature bit (0x4) and negotiates
features by AND, so an offer of features 0 is valid and requests no optional
features.

No UniXNU driver other than these diagnostic modes touches 0x778000 or APCS
GLB bit 0. T observed TX and RX indices at 0/0 on all three samples. U keeps
the queues untouched unless the TOC still matches PVT1 and all four indices
read exactly zero twice in a row (`CB-WU gate=0`). A nonempty or changing
queue stops the probe without writes (`gate=2` or `gate=1`).

At sample 2, after the gate passes, U writes one little-endian VERSION frame
at TX offset 0, verifies the payload, publishes TX head 8 after a barrier and
rings APCS GLB bit 0 once. It never resets an index and never writes clocks,
voltage, MPSS state or a queue tail. Samples 3 and 4 then read the TOC and
indices again. Up to 128 unread bytes of the RX FIFO are walked as complete
variable-length GLINK messages without advancing the RX tail. VERSION,
VERSION_ACK, OPEN_ACK, CLOSE, CLOSE_ACK, RX_DONE, signals and READ_NOTIF are
8 bytes; OPEN is 8 + align8(param2 & 0xffff) with the channel name in its
payload; TX_DATA and TX_DATA_CONT are 16 + align8(chunk). An unknown command,
a truncated message, a size overflow or leftover bytes stops the walk and sets
bad=1. U only reports OPEN; it never acknowledges or opens a channel.

If sample 3 sees an aligned peer VERSION (cmd 0, version 1) and the TX queue
is clean with tail/head 8/8, U may append exactly one VERSION_ACK (cmd 1,
version 1, features 0) at TX offset 8, publish head 16 and ring bit 0 once.
There is no retry and no second offer. Any malformed frame, unexpected
command, changing index or occupied queue stops further writes.

Interpret CB-WU lines:

- `send=3` means the local VERSION notification completed; 0 is a gate
  refusal, 1 a payload readback mismatch and 2 a head readback mismatch.
- `tx=tail/head` 8/8 shows the peer consumed our VERSION; 16/16 shows it also
  consumed our VERSION_ACK.
- `m=.. len=.. cmd=.. p1=.. p2=..` is one complete unread message. For a
  VERSION/ACK, cmd 0/1, p1 is the version and p2 is the advertised features.
- `m=.. open=1 ... name=..` reports an OPEN payload; `openReq=1` means its
  name matched `rpm_requests`. `frames=..` counts complete messages parsed.
- `ackSend=3` means the optional VERSION_ACK notification completed.
- `ready=1` requires a matching version-1 VERSION_ACK, consumed TX state and,
  if an ACK was sent, consumed TX state 16/16. It is only a version
  negotiation result; it does not open `rpm_requests` or claim any RPM
  service is ready.

Do not open a channel, send RPM requests or reset the queues in U. Once the
version exchange is confirmed, V performs the bounded `rpm_requests`
OPEN/OPEN_ACK exchange described below.

- https://github.com/torvalds/linux/blob/master/drivers/rpmsg/qcom_glink_rpm.c
- https://github.com/torvalds/linux/blob/master/drivers/rpmsg/qcom_glink_native.c
- https://github.com/LineageOS/android_kernel_oneplus_msm8998/blob/9932c9e387c8e9a82f3ce57b2104216c3ae958bb/drivers/soc/qcom/glink_smem_native_xprt.c
- https://github.com/LineageOS/android_kernel_oneplus_msm8998/blob/9932c9e387c8e9a82f3ce57b2104216c3ae958bb/arch/arm/boot/dts/qcom/msm8998.dtsi

## V — rpm_requests channel open (w1=18)

V reuses the U gate: at sample 2 it requires the PVT1 TOC and all four RPM
GFIFO indices to read zero twice in a row, then sends one VERSION (cmd 0,
version 1, features 0), publishes TX head 8 and rings APCS GLB bit 0 once.
It never resets an index. Samples 3 and 4 walk complete RX messages in order;
the RX tail is advanced only by the length of a frame whose header, size and
optional OPEN name were fully validated. This is normal message consumption,
not a queue reset. VERSION, VERSION_ACK, OPEN_ACK, CLOSE, CLOSE_ACK, RX_DONE,
signals and READ_NOTIF are 8 bytes; OPEN is 8 + align8(param2 & 0xffff), and
TX_DATA/TX_DATA_CONT are 16 + align8(chunk).

For every consumed frame V logs `CB-WV m=.. len=.. cmd=.. p1=.. p2=..` and:

- a v1 peer VERSION (cmd 0) earns exactly one VERSION_ACK (cmd 1, version 1,
  features 0), sent at the current TX head;
- a peer OPEN named `rpm_requests` (name length 12 or 13, compared over the
  12-byte channel name) earns exactly one OPEN_ACK (cmd 4, param1=rcid,
  param2=0) and records `rcid`; other OPENs, including `glink_ssr`, are
  consumed and logged without an ACK;
- a v1 peer VERSION_ACK marks version negotiation complete;
- an OPEN_ACK with param1=1 marks our local channel open;
- other recognised frames are consumed and logged only; unsupported commands,
  partial frames or trailing bytes set bad=1 and stop the walk.

After the sample 3 poll, if version negotiation is complete and the RPM has
opened `rpm_requests`, V sends exactly one local OPEN (cmd 2, lcid 1,
param2=13, payload `rpm_requests\0` padded to 16 bytes) and rings once.
Sample 4 polls again for the RPM's OPEN_ACK(1) and reports:

`CB-WV n=4 after tx=tail/head rx=tail/head msgs=.. bad=.. version=.. peerVer=..`
`verAck=.. remoteOpen=.. rcid=.. openAck=.. localOpen=.. ownAck=.. ready=..`

`ready=1` requires `ownAck=1`, `remoteOpen=1`, `version=1`, the peer VERSION
ACKed when one was seen, `openAck=1`, `localOpen=1` and drained TX
(tail == head). V sends no RPM request and does not claim any RPM vote has
been accepted; the next mode may send a bounded `rpm_requests` request.

- https://github.com/xVanTuring/UniXNU-tb128fu/blob/a9c3863dedbee6f319bff16d3b609ec6cef409bf/package/RpmGlink.cpp

## W — one bounded RPM request (w1=19)

W runs the V version and `rpm_requests` OPEN handshake first, then uses the
known-good V0 SMD RPM request format at sample 4 once `CB-WV ready=1` and both
RPM queues are drained. The single request is a deliberately nonexistent
resource, so it exercises the request path and the RPM reply without changing
any real voltage or clock:

- one TX_DATA frame (cmd 9, lcid 1, param2 0, chunk 40, left 0);
- payload `qcom_rpm_header { service_type="req\0", length=32 }`,
  `qcom_rpm_request { msg_id=1, flags=0 active, type=0x7a7a7a7a "zzzz",
  id=0, data_len=12 }` and `{ key="vlvl", nbytes=4, value=0 }`.

The 40-byte payload is followed by the normal TX barrier and APCS doorbell.
W polls the RX FIFO for up to 2 seconds, consuming complete frames and
printing `CB-WX` rows. A reply is a TX_DATA frame whose payload starts with
`service_type="req\0"` and contains a list of `{ msg_type, length, data }`
items: `"msg#"` carries the request id and `"err"` carries a text message
when the resource is rejected. `answered=1` means at least one such item was
parsed, `matched=1` means `msg#` was 1, and `error=1` means an `"err"` item
was present. The expected result for `"zzzz"` is a matched msg id and an
error such as `resource does not exist`; that proves request framing and
reply parsing without touching CX, MX, a clock or MPSS. No retry is made and
no second request is sent. X uses the verified request and reply path for the
real CX/MX level votes described below.

- https://github.com/torvalds/linux/blob/master/drivers/soc/qcom/smd-rpm.c
- https://github.com/torvalds/linux/blob/master/include/linux/soc/qcom/smd-rpm.h
- https://github.com/torvalds/linux/blob/master/drivers/clk/qcom/clk-smd-rpm.c
- https://github.com/torvalds/linux/blob/master/drivers/pmdomain/qcom/rpmpd.c

## X — CX and MX level votes (w1=20)

X runs the V version and `rpm_requests` OPEN handshake at samples 2 to 4.
It sends no RPM request until `CB-WV n=4 ... ready=1` and both RPM queues are
drained (TX tail == head and RX tail == head). At sample 4 it sends two
bounded active votes, one at a time, using the W request format:

- CX: type `rwcx` (`0x78637772`), id 0, key `vlvl`, value 384;
- MX: type `rwmx` (`0x786d7772`), id 0, key `vlvl`, value 384.

Both requests use `service_type="req\0"`, a 32-byte request body, `msg_id`
1 for CX and 2 for MX, active flags 0, and a 12-byte `{ key, nbytes=4, value }`
item. Value 384 is the MSM8998 RPM turbo voltage level used by the stock
`pm8998_s1_level` (CX) and `pm8998_s9_level` (MX) supplies, not 384 microvolts.
Each request is sent once and polled for up to 2 seconds for a complete reply.
X requires `answered=1`, matching `msg#`, and no `err` item before proceeding.
MX is sent only after CX is accepted and both queues are drained again. X does
not send `swen`, retry, reset a queue, touch clocks, reset MPSS or load
firmware; Y adds the enable vote and GCC clock gates described below.

Expected log markers are `CB-WX n=4 vote_send=3 msg=1 type=78637772 value=384`,
`CB-WX n=4 reply=1 msg=1 match=1 err=0`, `CB-WX n=4 cx ... ok=1`, then the
same sequence for `msg=2 type=786d7772`, ending with
`CB-WX n=4 vote done cx=1 mx=1 ...`. If CX fails, MX is not sent and the
final line reports `cx=0 mx=0`.

- https://github.com/torvalds/linux/blob/master/drivers/pmdomain/qcom/rpmpd.c
- https://github.com/torvalds/linux/blob/master/drivers/regulator/rpm-smd-regulator.c

## Y — CX/MX enable vote and MSS GCC clock gates (w1=21)

Y first repeats X and requires both `CB-WX ... cx ... ok=1` and
`CB-WX ... mx ... ok=1`, then sends the `regulator_set_load(vreg_cx,
100000)` request as `rwcx` id 0, key `ma` (`0x0000616d`), value 100 mA
(`msg_id` 3), followed by bounded active `swen=1` requests for `rwcx` and
`rwmx` (`msg_id` 4 and 5). This mirrors the stock proxy-vote sequence after
the `vlvl=384` level votes. Each reply must have `answered=1`, matching
`msg#` and no `err`; RPM queues must drain before the next request. No
request is retried.

After both `swen` votes succeed, Y maps the GCC window and applies the six
upstream MSM8998 MSS clock enables in the Linux `pil_mss_enable_clks` order:

- `iface_clk`: clear the branch gate in `GCC_MSS_CFG_AHB_CBCR` (`0x8a000`
  bit 0);
- `bus_clk`: clear `GCC_BIMC_MSS_Q6_AXI_CBCR` (`0x4401c` bit 0);
- `mem_clk`: set `GCC_APCS_CLOCK_BRANCH_ENA_VOTE` (`0x52004` bit 10) and
  wait for `GCC_BOOT_ROM_AHB_CBCR` (`0x38004`);
- `gpll0_mss_clk`: set `GCC_APCS_CLOCK_BRANCH_ENA_VOTE_1` (`0x5200c`
  bit 2);
- `snoc_axi_clk`: clear `GCC_MSS_SNOC_AXI_CBCR` (`0x8a03c` bit 0);
- `mnoc_axi_clk`: clear `GCC_MSS_MNOC_BIMC_AXI_CBCR` (`0x8a004` bit 0).

Y records `GCC_MSS_Q6_BIMC_AXI_CBCR` (`0x8a040`), `GCC_BOOT_ROM_BCR`
(`0x38000`) and `GCC_MSS_RESTART` (`0x79000`) before and after, but never
writes those registers. Branch clocks are considered on when bits 31:28 are
`0x0` or `0x2`; each write is polled for at most 100 ms and the sequence stops
at the first failure. Y then releases the GCC mapping and performs no Q6,
RMB, reset, firmware load, or further RPM traffic.

Expected markers are `CB-WY n=4 swen cx ... ok=1`,
`CB-WY n=4 swen mx ... ok=1`, `CB-WY n=4 before ...`,
`CB-WY n=4 iface ... ok=1` through `mnoc ... ok=1`, and
`CB-WY n=4 clocks done iface=1 bus=1 mem=1 gpll0=1 snoc=1 mnoc=1 ...`.
If CX/MX votes or either `swen` is rejected, no GCC register is written.

- https://github.com/LineageOS/android_kernel_oneplus_msm8998/blob/9932c9e387c8e9a82f3ce57b2104216c3ae958bb/drivers/soc/qcom/pil-msa.c
- https://github.com/LineageOS/android_kernel_oneplus_msm8998/blob/9932c9e387c8e9a82f3ce57b2104216c3ae958bb/drivers/clk/msm/clock-gcc-8998.c
- https://github.com/LineageOS/android_kernel_oneplus_msm8998/blob/9932c9e387c8e9a82f3ce57b2104216c3ae958bb/drivers/regulator/rpm-smd-regulator.c

## Z — RPM XO and QDSS proxy votes (w1=22)

Z first repeats Y and requires `CB-WY n=4 clocks done ...` with all six GCC
clocks successful (`w1MssClocksOk=1`). It then sends four more bounded RPM KVP
requests through the already-open `rpm_requests` channel. All use
`service_type="req\0"`, type `0x306b6c63` (`"clk0"`, `RPM_MISC_CLK_TYPE`),
and a 12-byte `{ key, nbytes=4, value }` item; active uses flags 0 and sleep
uses flags 1:

- `msg_id=6`, XO active, id 0, key `bEnA` (`0x62616e45`), value 1;
- `msg_id=7`, XO sleep, id 0, key `bEnA`, value 1;
- `msg_id=8`, QDSS active, id 1, key `STAT` (`0x54415453`), value 2147484;
- `msg_id=9`, QDSS sleep, id 1, key `STAT`, value 2147484.

This follows the downstream MSM8998 clock provider: `cxo_clk_src` is an RPM
branch clock at 19.2 MHz, so the branch conversion sends 1; `qdss_clk` is a
non-branch clock handed off with `INT_MAX` Hz and converted to kHz with
round-up (`ceil(INT_MAX / 1000) = 2147484`). Both active and sleep sets are
sent as the driver `clk_prepare` path does. Each request is sent once, waits
up to 2 seconds for `msg#`, and must return `answered=1`, matching `msg#` and
no `err`; TX and RX indices must drain before the next request. No retry is
made. Z performs no GCC write, Q6/RMB access, reset or firmware load.

Expected markers are `CB-WZ n=4 proxy msg=6 state=0 id=0 key=62616e45 value=1
... ok=1`, the matching `msg=7/8/9` rows, and
`CB-WZ n=4 proxy done xo=1 qdss=1 tx=... rx=...`.

- https://github.com/LineageOS/android_kernel_oneplus_msm8998/blob/9932c9e387c8e9a82f3ce57b2104216c3ae958bb/drivers/clk/msm/clock-gcc-8998.c
- https://github.com/LineageOS/android_kernel_oneplus_msm8998/blob/9932c9e387c8e9a82f3ce57b2104216c3ae958bb/drivers/clk/msm/clock-rpm.c
- https://github.com/LineageOS/android_kernel_oneplus_msm8998/blob/9932c9e387c8e9a82f3ce57b2104216c3ae958bb/include/soc/qcom/clock-rpm.h

## AA — MBA staging and Q6 self-auth start (w1=23)

AA first repeats Z and requires both `CB-WY ... clocks done ...` and
`CB-WZ ... proxy done xo=1 qdss=1 ...`. It also requires the board input
build to provide an MBA image through the optional local build variable
`CHEESEBURGER_MBA_IMAGE`; the normal repository contains an empty stub and
never commits proprietary firmware. When set, the build script emits an
assembly `.incbin` object defining `cb_mba_image` and `cb_mba_image_end` and
adds it to `libCheeseburgerInput.a`. Without it AA logs `mba unavailable` and
writes nothing.

AA checks the embedded image is a 52-byte-or-larger ELF no larger than
2 MiB, verifies the `0x94500000..0x94700000` staging range is outside the
live XNU physical span, and records the pre-load Q6/RMB state without
writes. It then copies the MBA image to `0x94500000`, verifies readback, and
assigns the 1 MiB MBA/DP pool at `0x94500000` from `VMID_HLOS` (3) to
`VMID_MSS_MSA` (0xF, matching `qcom,mem-protect-id`) through the SCM
`MEM_PROT_ASSIGN_ID` (0x16) call, then writes only the upstream self-auth
entry registers (`RMB_MBA_IMAGE = 0x94500000`, zero DP
`RMB_PMI_CODE_START`/`LENGTH`, and `GCC_MSS_RESTART = 0`). The Q6
power/reset sequence follows `__pil_q6v55_reset` with the upstream
microsecond delays: assert core/bus resets, enable `QDSP6SS_XO_CBCR`, bring
up BHS and require `QDSP6V62SS_BHS_STATUS` bit 0, bypass LDO, clear the QMC
memory clamp, set memory power bits 28 through 0 one at a time, clear WL/IO
clamps, release core reset and stop, then enable the core clock. It samples
`RMB_PBL_STATUS` (must be 1) and `RMB_MBA_STATUS` (must be 1 or 2) for up to
1 s and 5 s respectively and logs protocol/meta/debug and Q6 registers.

AA does not load `MODEM.MDT` or any `MODEM.Bxx` segment, does not release the
modem for Wi-Fi service, and does not retry. On any check or timeout it stops
and logs the failing register. Expected markers are `CB-AA n=4 mba ...`,
`pre q6`, `pre rmb`, `bhs62=... ok=1`, `pbl=1`, `mba status=... ok=1`, and
`CB-AA n=4 done mba=1 modem=0`.

- https://github.com/LineageOS/android_kernel_oneplus_msm8998/blob/9932c9e387c8e9a82f3ce57b2104216c3ae958bb/drivers/soc/qcom/pil-q6v5.c
- https://github.com/LineageOS/android_kernel_oneplus_msm8998/blob/9932c9e387c8e9a82f3ce57b2104216c3ae958bb/drivers/soc/qcom/pil-msa.c

## AB — Q6 held-reset control (w1=24)

AB repeats AA's MBA staging, SCM assignment, RMB setup, XO, BHS and memory
power sequence but stops before clearing `Q6SS_CORE_ARES`/`Q6SS_STOP_CORE` or
setting `Q6SS_CLK_ENA` in `QDSP6SS_GFMUX_CTL`. It logs `CB-AA n=4 hold
reset=... gfmux=... pwr=... mem=...`, releases its mappings, and never polls
PBL or MBA. A stable run isolates the failure to Q6 execution after reset
release; an immediate reset would place it in the preparation or power
sequence. It performs no retry, modem authentication, firmware load, or Data
write.

## AC — staged Q6 release diagnostic (w1=25)

AC repeats AB through memory power, then separates the final two upstream
release writes with 50 ms USB-log barriers. It first clears
`Q6SS_CORE_ARES`/`Q6SS_STOP_CORE` while leaving `Q6SS_CLK_ENA` clear and logs
`CB-AC n=4 release ...`. After `CB-AC n=4 clock-pre ...`, it sets
`Q6SS_CLK_ENA` and logs `CB-AC n=4 clock-post reset=... gfmux=... pwr=... rmb=...`
before resuming the AA PBL/MBA poll. The mode still performs no retry or Data
write; it exists only to place the first observed reset after Q6 reset release
or after core clock enable/execution.

## AD — low-memory SCM round-trip (w1=26)

AD repeats AC's staged Q6 release while moving the SCM argument page out of
the kernel image into the unused second MiB of the fixed MBA reserve
(`0x94600000`). It logs the static kernel page and low physical page, performs
HLOS->MSS, MSS->HLOS, and final HLOS->MSS boundary assignments with the same
`MEM_PROT_ASSIGN_ID` payload, then continues the AC release sequence. This
separately tests descriptor physical address, SCM ownership transitions, and
Q6 execution without changing the MBA image or Data.

## AE — STRAP_ACC write diagnostic (w1=27)

AE repeats AC (`w1=25`) and adds one read of `QDSP6SS_STRAP_ACC`
(`0x110`) before the Q6 reset assert, then writes `0x20` (the mainline
MSM8998 value) and logs `CB-AE n=4 strap pre=%x post=%x`. Nothing else
changes.

Single boot: `CB-AE n=4 strap pre=0 post=20`, then the same
`CB-AC n=4 release reset=4 gfmux=100 pwr=30c0000 mem=1fffffff` and
`CB-AC n=4 clock-pre ...` with no `clock-post`; the device dropped off
USB to 900E. The bootloader left STRAP_ACC at 0 and writing 0x20 is not
sufficient to fix the failure.

## AF — split CORE_ARES / STOP_CORE release (w1=28)

Vendor-driver evidence, checked before changing anything: LineageOS 18.1
`android_kernel_oneplus_msm8998` ships the same `drivers/soc/qcom/pil-q6v5.c`
(sha256 `aa33f401...84f4`) and the cheeseburger DTB selects
`compatible = "qcom,pil-q6v55-mss"` with `qcom,qdsp6v62-1-2`,
`qcom,pil-self-auth`, `qcom,mem-protect-id = <0xF>` and no
`qcom,override-acc`. `pil_q6v5_reset()` therefore runs
`__pil_q6v55_reset()`, which asserts
`CORE_ARES | BUS_ARES_ENA | STOP_CORE`, enables XO/BHS/LDO/memory,
clears `QDSP6SS_PWR_CTL` clamps, then clears `CORE_ARES | STOP_CORE`
in one write and finally sets `Q6SS_CLK_ENA` in `QDSP6SS_GFMUX_CTL`.
The vendor intends the simultaneous clear; the mainline split order is
not this device's production sequence.

AF is a stage-separation diagnostic only. It keeps the vendor sequence
through memory power, then clears only `CORE_ARES` (`reset=5`), enables
GFMUX while `STOP_CORE` stays set (`gfmux=102`), logs
`CB-AG n=4 clock-stopped ...`, then clears `STOP_CORE` and logs
`CB-AG n=4 exec-release ...`.

Single boot: `CB-AG n=4 core-release reset=5 gfmux=100 pwr=30c0000`;
`CB-AG n=4 clock-stopped reset=5 gfmux=102 pwr=30c0000 rmb=0/0`;
the heartbeat continues for ~48 ms after clock-stopped (~100 ms after
the GFMUX write). After clearing `STOP_CORE` there is no
`exec-release`/`start` line and the device disappears from USB.
Clock-on with the core held stopped is stable; the failure is tied to
the STOP_CORE release (execution start), not to clock enable or the
reset-clear ordering.

## WLFW host and MPSS prerequisite

The cheeseburger DTB carries `qcom,wcn3990-wifi` and
`qcom,icnss@18800000`. LineageOS 18.1 `drivers/soc/qcom/icnss.c`
connects through `qmi_connect_to_service(..., WLFW_SERVICE_ID_V01 =
0x45, ...)` and registers a `subsys_notif_register_notifier("modem", ...)`
handler with an `ICNSS_MODEM_CRASHED` state. WLFW is a QMI service hosted
by the MPSS, and the WCN3990 firmware (`WLANMDSP.MBN`) is loaded through
it. MPSS startup is therefore a prerequisite for the WCN3990 Wi-Fi path
on this board.

## AG — AB held-reset read-only HALT/IMEM diagnostic (w1=29)

AG repeats AB (`w1=24`) and, while the Q6 reset is still held (`reset=7`,
`gfmux=100`), adds read-only reads and logs `CB-AP n=4`:

- HALT ports `0x1f63000` (q6), `0x1f65000` (modem), `0x1f64000` (nc):
  `+0x0` HALTREQ, `+0x4` HALTACK, `+0x8` IDLE (each map is 0x10).
- `QDSP6SS_RST_EVB (q6+0x10)`, `QDSP6SS_DBG_CFG (q6+0x18)`,
  `QDSP6SS_STRAP_ACC (q6+0x110)`.
- IMEM `0x146bf000`: `restart_reason@0x65c`, `dload_type@0x1c`,
  `mem_dump_table@0x10` (2 words), and `qcom,msm-imem-pil@0x94c`
  (`name[8]`, `start`, `size` as 5 words).

Single boot (COM11): `CB-AP n=4 halt q6=0/0/1 ok=1 modem=0/0/0 ok=1
nc=0/0/1 ok=1`; `CB-AP n=4 q6 rst_evb=0 dbg_cfg=1 strap=0`;
`CB-AP n=4 imem rr=1eb09df3 dload=ffffffff md=9fff2400/0
pil=86a0cc30/357cd954/d8fe8966/4284ad2b/41e3e140`. No HALTREQ/HALTACK
is left by the bootloader; q6 and nc report idle=1 while the modem port
reports idle=0 (not idle). `RST_EVB` is 0, `DBG_CFG` is 1, `STRAP` 0.
The IMEM PIL block does not hold "modem" (bootloader never wrote it);
`restart_reason` is not a recognized Qualcomm code. The device remained
on Apple USB with heartbeats (AB never clears reset).

## AH — AB held-reset modem AXI halt handshake (w1=30)

AH repeats AG (`w1=29`) and, with the Q6 reset still held, runs one
vendor `pil_q6v5_halt_axi_port`-style handshake on the modem HALT port
only (`0x1f65000`): write `HALTREQ (0x0) = 1`, poll `HALTACK (0x4)`
with `IODelay(50)` up to 2000 iterations, read `IDLE (0x8)`, then write
`HALTREQ = 0`.

Single boot: `CB-AQ n=4 halt-modem pre=0/0/0 post-req=1 ack=0 idle=0
loops=2000` and `CB-AQ n=4 halt-modem clear req=0 ack=0 idle=0`.
HALTACK stayed 0 and IDLE stayed 0; the request was cleared back to 0.
The `t=` timestamps (microseconds) put `CB-AP q6 rst_evb` at 578909104
and the `CB-AQ` line at 579566635: the loop took ~657 ms, not the
nominal 100 ms (~329 us per iteration). XNU `IODelay(50)` goes through
`delay_for_interval()` and may block (`assert_wait_deadline` +
`thread_block`) instead of spinning. So the real no-ACK window was about
657 ms; IDLE was read only before the request and after the loop, not
continuously.

Interpretation is open: either the modem AXI port is genuinely wedged
(non-idle, no halt ack), or a port whose MSS is held in reset does not
evaluate halt requests. `q6`/`nc` read IDLE=1 at AG but may sit in
different reset/clock domains, and `pil-q6v5.c:191..208` notes that
after a successful halt the port stays halted until reset. A w1=31
cross-port HALTREQ handshake on nc/q6 is therefore NOT a valid control
and is cancelled. Do not clear the Q6 reset after an AH-state handshake.

## PIL HALT usage in the vendor driver (source check)

LineageOS 18.1 (9932c9e3) `pil-q6v5.c:190-209`
`pil_q6v5_halt_axi_port()` is only reached from `pil_mss_shutdown()`
(`pil-msa.c:283-338`, `.shutdown`), its cleanup callers
(`__pil_mss_deinit_image` :363, `pil_msa_auth_modem_mdt` failure path
:771) and `pil_shutdown()` (`peripheral-loader.c:1086-1107`). The
vendor cold-boot path `pil_boot()` never asserts HALTREQ before MBA
load. HALT_ACK_TIMEOUT_US is 25000 (25 ms), poll interval 50 us.

## MBA/PBL handoff audit (offline, no device action)

Vendor path (LineageOS 18.1 9932c9e3): `pil_mss_reset_load_mba()`
(`pil-msa.c:554-685`) → `pil_mss_reset()` (`:469-552`) →
`pil_q6v5_reset()` → `__pil_q6v55_reset()` (`pil-q6v5.c:358-558`).
`pil_boot()` then goes `mem_setup` (skipped: no `qcom,pas-id` /
`qcom,pil-mss-memsetup`) → `pil_assign_mem_to_subsys_and_linux(modem)`
→ load MODEM.Bxx → auth.

- Firmware: `request_firmware("mba.mbn")` unless `non_elf_image`
  (`mba.b00`); `request_firmware("msadp")` optional. Stock OTA
  `firmware-update/NON-HLOS.bin` sha256 `75ff67a0…732d` (matches
  `img/wifi-fpd/NON-HLOS.bin`), FAT lists `/IMAGE/MBA.MBN` 230056 B
  sha256 `1ed9ea23…66e` and **no `msadp`** (410 files, no adp/msa/dp
  hit) → `dp_size=0`, `mba_dp_size=SZ_1M` (1 MiB), exactly what the
  1 MiB SCM assignment covers. The same 230056 B appear once in
  `payload-kernel.macho` at offset `0x3ae90` (latest build).
- DMA/staging: vendor uses `dma_alloc_attrs(dma_dev, mba_dp_size,
  32-bit mask, SKIP_ZEROING|STRONGLY_ORDERED)` from `qcom,pil-mba-mem`
  (`pil_mba_region` 0x94500000 + 2 MiB); local writes 0x94500000..+
  1 MiB through `mapPhysical()` = `IODeviceMemory::map(... |
  kIOMapInhibitCache)`. XNU maps `kIOInhibitCache` to `VM_WIMG_IO`
  (`IOMemoryDescriptor.cpp:362`), and `wimg_to_pte()` uses
  `CACHE_ATTRINDX_POSTED_COMBINED_REORDERED` when `is_dram_addr(pa)`
  (ADT dram-base 0x80000000, dram-size 0x1fccc0000 → true). Non-cached
  device mapping + `dsb sy` + readback (`copy=1`); no CPU cache to
  flush. The vendor DMA address within the 2 MiB pool is not read back
  in any log (assumed 0x94500000; RMB_MBA_IMAGE is written with that
  same value, so self-consistent).
- SCM: vendor `pil_assign_mem_to_subsys()` = `hyp_assign_phys(addr,
  size, {VMID_HLOS}, {VMID_MSS_MSA}, {PERM_READ|PERM_WRITE})`
  (`peripheral-loader.c:324-338`; `subsys_vmid` from
  `qcom,mem-protect-id=<0xF>` at :874). Local `cbScmAssignMba(0x94500000,
  0x100000)` sends the same HLOS→0xF RW request through the ARM64
  7-arg `MEM_PROT_ASSIGN` (0x1117) layout; args page static kernel page
  phys `0x180c33000` (AD log), civac/ivac around the SMC.
- RMB: vendor writes `RMB_MBA_IMAGE (0x00)=start`, `RMB_PMI_CODE_START
  (0x14)=0`, `RMB_PMI_CODE_LENGTH (0x18)=0` after restart=0/clocks, then
  `__pil_q6v55_reset`; same fields/order local. `RST_EVB` (0x10) is only
  written in the non-self-auth branch; local reads 0. DP fields zero in
  both. `QDSP6SS_DBG_CFG` (0x18) is 1 (bootloader default); vendor
  writes it only if `modem_dbg_cfg!=0`.
- Differences vs vendor found: (1) local enables GCC clocks before
  writing `GCC_MSS_RESTART=0` (vendor restart=0 then clks); (2) local
  never writes the IMEM `qcom,msm-imem-pil` info (name "modem", start,
  size; local read is garbage, vendor writes it at pil_desc_init /
  pil_setup_region — crash-dump metadata only); (3) local `IODelay`
  can block (~329 us for 50 us) whereas vendor uses spinning udelay;
  (4) no `pil_mss_power_up` vreg/cxrail_bhs (absent from this DTB in
  both); (5) no pre-MBA modem_region assignment (vendor also does not;
  mainline 4360f93ac39c is for `has_alt_reset` warm-reset devices —
  only sdm845 in v5.10 — and is not this vendor driver).
- Evidence gap: no post-release reading of `RMB_PBL_STATUS`/
  `RMB_MBA_STATUS` (AF died before the first post-release log line; it
  proves nothing about entering PBL, let alone MBA). Existing IMEM
  restart_reason reads were non-standard (0x1eb09df3 / 0x1eb01df2) and
  cannot tell PBL-stage from MBA-stage. Minimal new evidence needed:
  read RMB_PBL_STATUS and RMB_MBA_STATUS immediately after writing
  reset=4 (STOP_CORE clear), then sample them at short intervals; 1/2
  means PBL/MBA reached the vendor success status, 0 means the failure
  is at/before PBL completion.

## AI — AF early RMB PBL/MBA observation (w1=31)

AI is an explicit diagnostic option (default off; none of w1=1..30 or
no-w1 change). It reuses the w1=28 (AF) split path unchanged: clear
CORE_ARES only, enable GFMUX with STOP_CORE set, then clear STOP_CORE
(5->4). It inherits no AH HALTREQ write and changes no power, clock
order, firmware, SCM (still 1 MiB), Data or OTG state.

Right after the final `writeMmio(q6,0x14,reset)` and `dsb sy` — before
the 50 ms delay and the Q6 readback in `CB-AG exec-release` — AI samples
`RMB_PBL_STATUS` (0x4180004) and `RMB_MBA_STATUS` (0x418000c) (RMB base
0x4180000). Time is `mach_absolute_time()` converted with
`absolutetime_to_nanoseconds()`, relative to the first sample:
- immediate first sample: `CB-AJ n=4 s0 us=<elapsed> pbl=<x> mba=<x>`;
- bounded follow-up samples (busy spin to 0.5/1/2/4/8/16/32/64 ms):
  `CB-AJ n=4 s<N> us=<elapsed> pbl=<x> mba=<x>` (no IODelay inference);
- then the original AF code resumes (50 ms delay, `CB-AG exec-release`,
  PBL/MBA poll).

Status-code reading: `pbl=1` is vendor `STATUS_PBL_SUCCESS`; `mba=1/2`
are XPU unlocked (unlocked / unlocked scribbled). All-zero samples (or
no `s0` line at all) only mean completion was not observed, not that
the failure happened before PBL. A non-1 PBL value is an error code.
Built and verified at commit 20f939e0 as
`E:\WindowsData\Project\ios16\img\ab-runs\wifi-ai-persist`. Single boot
(COM11): `CB-AJ n=4 s0 us=2 pbl=0 mba=0`, then s1..s8 at us=502, 1002,
2001, 4003, 8003, 16003, 32002, 64002 — all `pbl=0 mba=0`. Last HB
t=250294083 (49.7 ms after s0); no `CB-AG n=4 exec-release` appeared;
device then went 900E. So the device is alive at least through s8
(64.0 ms after the STOP_CORE clear) and PBL_STATUS is still 0 there.
The ~114 ms "next line" is only nominal: IODelay may overrun, the
exec-release IOLog args read several Q6 registers before printing, and
COM may drop a tail — **death before 114 ms is not asserted**. `pbl=0`
at 64 ms does not prove PBL failed (vendor waits up to 1 s), only that
PBL had not reported success within the observed window.

## AJ — AI late-window RMB samples (w1=32)

AJ is an explicit diagnostic (default off; w1=1..31 unchanged) that
keeps the AI w1=31 0.5..64 ms busy-spin samples as a within-run control
(s0..s8, CB-AJ lines) and then, from the same t0 (`mach_absolute_time`
converted to us), samples only `RMB_PBL_STATUS (0x4180004)` and
`RMB_MBA_STATUS (0x418000c)` near 72/80/88/96/104/112/120/128 ms.

After 64 ms the wait is a bounded yielding wait (`IOSleep(1)` until
each deadline), not a spin and not extended to 1 s; every emitted line
carries the real measured elapsed us. If a wake-up overshoots a point,
that point is skipped — no burst catch-up (`CB-AK n=4 s<ms> us=... pbl=
... mba=...`). After the late window (or its last emitted sample) a
Q6-read-free marker `CB-AK n=4 rmb-done us=<elapsed>` is printed before
the original `IODelay(50000)` + `CB-AG n=4 exec-release` Q6 register
readback, separating the RMB-only stage from later Q6 access. Then the
original bounded PBL/MBA poll loop runs and reports changes as before.

No change to reset sequence, power, clocks, firmware, SCM (1 MiB),
HALT, Data or OTG. All-zero samples (or missing lines) only mean
completion was not observed; they do not prove the failure is in
fetch/XPU. If this version also shows only zeros and drop-off, the
time-schedule tuning path stops. Built and verified at commit 66b4e738.

Single boot (COM11): CB-AJ s0..s8 identical to AI (all pbl=0 mba=0
through us=64002), then `CB-AK n=4 s72 us=72254 pbl=1 mba=2` and
`CB-AK n=4 rmb-done us=72294`. `pbl=1` is vendor STATUS_PBL_SUCCESS and
`mba=2` is STATUS_XPU_UNLOCKED_SCRIBBLED (vendor accepts 1 or 2), so
**PBL and MBA both reported success by ~72 ms**. No `CB-AG exec-release`
appeared afterwards and the device went 900E. **Caveat:** the
exec-release IOLog arguments read several Q6 MMIO registers (0x14/0x20/
0x30 + RMB) before the line prints, so a missing line cannot tell whether
the AP was already dead before those reads or whether a readback hung;
it does not prove death at ~40 ms.

Known bug (fixed in w1=33): the late-loop skip compared microseconds
(`us`) against `lateMs[]` in milliseconds, so after the 72 ms sample the
80..128 ms points were skipped (`rmb-done` printed at 72294 us).
Status: booted once, device now 900E.

## AK — post-MBA-ready RMB-only observation (w1=33)

Explicit diagnostic, default off (w1=1..32 and no-w1 unchanged). Reuses
the AI/AJ handoff and the fixed AJ late loop (`us >= lateMs[next] *
1000u`; boundary tests cover 72 254 / 79 999 / 80 000 / 127 999 /
128 000 us). When the late loop sees `pbl==1 && mba in {1,2}` it breaks
immediately and prints `CB-AL n=4 ready us=<us> pbl=1 mba=<x>`; if the
whole 128 ms window passes without that, it prints
`CB-AL n=4 not-ready us=<us>` and returns.

From ready it runs a bounded post-MBA-ready observation with **no Q6
register reads** (no exec-release, no start/poll Q6 reads):
- 40 steps x 10 ms (≈400 ms after ready) of `IOSleep(1)` waits;
- every 50 ms a Q6-read-free liveness marker `CB-AL n=4 alive us=<us>`
  is printed *before* any MMIO read in that step;
- only `RMB_PBL_STATUS (0x04)` and `RMB_MBA_STATUS (0x0c)` are read;
  on change it prints `CB-AL n=4 chg us=... pbl=%x(%d) mba=%x(%d)`
  (raw + int32), breaks early on a negative signed status;
- ends with `CB-AL n=4 obs-done us=... pbl=%x(%d) mba=%x(%d) chg=0/1
  timeout=0/1` (timeout=1 when no status change was seen) and returns
  (skipping the old exec-release / start / poll path).

No SCM change, no auth command, no MODEM segment load, no Data/OTG
change. Built and verified at commit e839e6e9.

## Vendor post-MBA-ready order and MODEM.MDT facts (offline)

After MBA ready (`pbl=1`, `mba=1/2`) the vendor's next step is **not**
the 112 MiB modem-region share: `pil_msa_mss_reset_mba_load_auth_mdt`
(`pil-msa.c:784-796`) calls `pil_msa_auth_modem_mdt` (`:687-782`):
dma_alloc a 4K-aligned metadata buffer (whole MODEM.MDT, 8412 B →
0x3000 aligned), SCM-assign it HLOS→MSS RW, `RMB_PMI_CODE_LENGTH=0`,
`RMB_PMI_META_DATA=mdata_phys`, `RMB_MBA_COMMAND=CMD_META_DATA_READY
(0x1)`, poll `RMB_MBA_STATUS` for `STATUS_META_DATA_AUTH_SUCCESS (0x3)`
or negative (timeout 10 s); on failure `pil_mss_shutdown` + reclaim the
MBA buffer to Linux + free; on success reclaim the metadata buffer.
Only after init_image returns does `pil_boot` (`peripheral-loader.c:
992-1031`) do `mem_setup` (no-op on this board: no `qcom,pas-id` /
`qcom,pil-mss-memsetup`), then `pil_assign_mem_to_subsys_and_linux`
(modem region 0x8d000000 + 0x7000000, HLOS+MSS RW), then load
MODEM.Bxx via `pil_load_seg`/`pil_msa_mba_verify_blob` (RMB_PMI_CODE_
START, `CMD_LOAD_READY 0x2`, accumulated RMB_PMI_CODE_LENGTH), then
`pil_reclaim_mem(..., desc->subsys_vmid)` hands the modem region from
sources `[HLOS,MSS_MSA]` to destination `[MSS_MSA,RW]`. Only after that
does `pil_msa_mba_auth` wait for `STATUS_AUTH_COMPLETE (0x4)` and
reclaim/free MBA/DP back to HLOS.

MODEM.MDT facts: stock OTA NON-HLOS `/IMAGE/MODEM.MDT` 8412 B sha256
`f1c05dbcbf988d447de30ad7dcb620f029bf13c00940cf8908ae87019500aae1`;
30 phdrs, entry 0x8d000000, loadable paddr span exactly
0x8d000000..0x94000000; 27 MODEM.Bxx segments totalling 56,682,497 B.
`mba=2` alone does not prove a 112 MiB XPU violation.

### AK single-boot result (w1=33, COM11)

Booted once with `cheeseburger-e839e6e-id-20g81-wifi-ak-persist.img`
(SHA-256 `7c26492fc1042e43fd8a2a9d8a49745b90a82bbb53fb4d31705492f6d055dad6`)
from fastboot `16149951`; no flash/erase/reset, OTG off, Data unchanged.
`CB-AJ s0..s8` matched AI (through 64 ms `pbl=0 mba=0`), then
`CB-AK n=4 s72 us=72381 pbl=1 mba=2` and
`CB-AL n=4 ready us=72381 pbl=1 mba=2`. The Q6-read-free observation
printed eight `CB-AL alive` markers (us=124262, 172039, 223121,
272040, 322935, 372563, 424560, 472165) and completed:
`CB-AL n=4 obs-done us=472234 pbl=1(1) mba=2(2) chg=0 timeout=1`.
There was no status change, no negative status, and no Q6 register read
in this window. After the branch returned, sample 4 continued
(`CB-WG n=4`, `CB-W1 sample=4 ... IO80211Controller service=0`), Apple
USB COM11 stayed enumerated (status OK), and no 900E occurred.

This rules out PBL/MBA startup itself as the immediate cause of the AJ
drop: when the diagnostic stops before the post-`rmb-done` Q6 reads,
the AP remains alive for about 472 ms and reaches sample 4 with
`pbl=1 mba=2` unchanged. It narrows the AJ failure window to the skipped
tail after `rmb-done` (50 ms delay, the `exec-release` argument reads of
Q6 0x14/0x20/0x30 and RMB 0x04/0x0c, and the following start/poll path).
It does not yet identify which Q6 read or later access caused 900E; a
minimal follow-up should separate those reads rather than run another
timing sweep.

## AL — MODEM.MDT metadata authentication (w1=34)

Independent diagnostic, default off (`probe >= 1 && probe <= 34` at the AL
commit; the later A4 dispatcher extends the range to 35 while keeping
`w1=34` on the original 201203 profile). It is tagged `CB-AM` on the wire to
avoid reusing AK's
`CB-AL`. It repeats the validated AA→Z clocks/proxy/MBA setup and the split
CORE_ARES/GFMUX/STOP_CORE sequence, then the same AI/AJ early and late RMB
samples. Once `pbl==1` and `mba in {1,2}` is observed, it calls
`w1MssMdtAuth(rmb)` immediately and returns. If the 128 ms late window never
sees MBA ready, it logs `CB-AM n=4 not-ready` and returns. From the STOP_CORE
clear onward the AL path reads RMB only: there is no Q6 read, no fall-through
to `CB-AG exec-release`, and no other post-ready path.

### Firmware embedding and runtime validation

The normal repository still ships empty stubs. Setting the optional build
variable `CHEESEBURGER_MODEM_MDT` to the stock 20G81 `MODEM.MDT` embeds the
exact 8412-byte file as `_cb_modem_mdt_image` .. `_cb_modem_mdt_image_end`
through `CheeseburgerModemMdtImage.S` in `libCheeseburgerInput.a`. The builder
rejects any size other than 8412, any SHA-256 other than
`f1c05dbcbf988d447de30ad7dcb620f029bf13c00940cf8908ae87019500aae1`, or a
non-ELF blob. `build-report.json` records `modem_mdt_image_embedded`,
`modem_mdt_image_sha256` and `modem_mdt_image_size`. At runtime AL checks the
8412-byte length and the ELF32 header (phoff 52, phentsize 32, phnum 30,
entry 0x8d000000), logging `CB-AM n=4 mdt ... ok=1` before any buffer write.

### Metadata buffer and ownership

Vendor `pil_msa_auth_modem_mdt` allocates `size=8412` through the fixed
`qcom,pil-mba-mem` removed-DMA device: the 2 MiB `pil_mba_mem` region at
0x94500000..0x94700000. The vendor first-fit `removed_alloc` gives the 1 MiB
MBA allocation pages 0..255 (0x94500000..0x94600000); the metadata request is
PAGE_ALIGN(8412)=0x3000 (three pages, order 2, 4K aligned) and lands at
0x94600000..0x94603000. AL uses exactly that 0x94600000/0x3000 slice:
- 4 KiB aligned and below 4 GiB (DMA_BIT_MASK(32));
- inside the reserved 2 MiB pool, disjoint from the 1 MiB MBA range;
- disjoint from `cbScmArgsPage`, whose static physical page was measured at
  0x180c33000 in AD, and from the XNU physical span checked before MBA copy;
- AD's low-SCM diagnostic once reused 0x94600000 as a scratch SCM page, but
  AL never enables `lowScm`; each diagnostic is a fresh boot and AL maps,
  copies and releases its own mapping before any SCM transfer.

`mapPhysical(0x94600000, 0x3000)` is the same inhibited-cache device mapping
used for MBA (`kIOMapInhibitCache` → `VM_WIMG_IO` for this DRAM range). AL
copies the 8412 bytes, executes `dsb sy`, verifies all 8412 bytes by readback,
then releases the CPU mapping. It does not access the buffer again while MSS
owns it. The buffer is not a 112 MiB modem-range share.

### SCM and vendor authentication sequence

After the copy passes, AL calls the proven `MEM_PROT_ASSIGN_ID` path for
0x94600000/0x3000, HLOS (3) → MSS_MSA (0xF), read|write. If that SCM call is
nonzero it logs and returns without any RMB write. With the transfer accepted,
AL writes only RMB registers: `RMB_PMI_CODE_LENGTH (0x18)=0`,
`RMB_PMI_META_DATA (0x10)=0x94600000`, then `RMB_MBA_COMMAND (0x08)=1`
(CMD_META_DATA_READY), with `dsb sy`. It polls `RMB_MBA_STATUS (0x0c)` using a
10 s mach-time deadline and `IODelay(50)`, logging every raw value as
`CB-AM n=4 status us=... raw=%x(%d)`. Status `0x3` is success; a negative
signed value or the 10 s timeout stops the poll. There is no retry.

Regardless of success, negative status or timeout, AL makes exactly one
attempt to return the 0x3000 range MSS (0xF) → HLOS (3), read|write|exec,
matching vendor `pil_assign_mem_to_linux`. No buffer is reclaimed or reused if
that return call fails, and the helper never accesses the metadata buffer
again. It logs the final raw/signed status, true elapsed microseconds, buffer
return rc and `ok=1` only when status==3 and the HLOS return succeeded:
`CB-AM n=4 done us=... pbl=... mba=%x(%d) chg=... timeout=... mss=... hlos=... ok=...`.
AL never loads MODEM.Bxx, never shares the 112 MiB modem region, never starts
the full modem image and does not change Data or OTG.

### Built artifact (not booted)

Built and verified at commit `f9f32932` with `CHEESEBURGER_MBA_IMAGE`,
`CHEESEBURGER_MODEM_MDT`, the AF 40G Data seed, GPU addon and owner trust
cache; `debug=true`/`serial=true`, command line 994+NUL=995 bytes including
`w1=34`. kernel `5d116149e0af4833578513ee61ed549d6178c5903056bd8c510322abf97dc229`;
payload `d4c93d7abec9f6d5d70047ed740fb5ecb4121848cbbd4e9aea0d4f29381e7773`;
payload-kernel `7ef00696b15df4c23cd74f686b9e8911be30d51b63f24f99e27d9e489d1a9bb5`;
ADT `9ec2da0199a93bd840350566f6ae19b0f37abf3fb26e8cf166f35e9bf8c4bca9`;
trust `b49eef61b3ef588c35bd0fdde4b359cd29f0ba25399e440e3ba0dad34ba87290`.
The payload kernel contains the exact MDT once at 0x73168 and MBA once at
0x3aec0; ADT `/chosen/unixnu-log` has debug=1/serial=1. Verification reports
payload/kernel/ADT/trust matches, trust mapping and DarwinBoot cache validity
all true. Image:
`E:\WindowsData\Project\ios16\img\ab-runs\wifi-al-persist\cheeseburger-f9f3293-id-20g81-wifi-al-persist.img`
(81,383,424 B, SHA-256 `0e64814030748294ecd3ee9636686072936419ea9d5ebccdec64802f4587cfb2`).
Status: built and packed, not booted; waiting for an explicit device command.

### AL single-boot result (w1=34, COM11)

Booted once with `cheeseburger-f9f3293-id-20g81-wifi-al-persist.img`
(SHA-256 `0e64814030748294ecd3ee9636686072936419ea9d5ebccdec64802f4587cfb2`)
from fastboot `16149951`; no flash/erase/reset, OTG off, Data unchanged.
`CB-AJ s0..s8` was unchanged, `CB-AK n=4 s72 us=72367 pbl=1 mba=2` fired,
then `CB-AM n=4 ready us=72367 pbl=1 mba=2`. The new path logged:
- `CB-AM n=4 mdt bytes=8412 magic=464c457f ph=52/32/30 entry=8d000000 ok=1`
- `CB-AM n=4 layout mdt=94600000/3000 align=1 inpool=1 mba-ov=0 args=180c37000 args-ov=0 low32=1 ok=1`
- `CB-AM n=4 copy bytes=8412 ok=1`
- `CB-AM n=4 scm mss=0 size=3000`
- `CB-AM n=4 start meta=94600000 len=0 cmd=1`
- `CB-AM n=4 status us=34 raw=2(2)`
- `CB-AM n=4 status us=5051 raw=3(3)`
- `CB-AM n=4 done us=6778 pbl=1 mba=3(3) chg=1 timeout=0 mss=0 hlos=0 ok=1`

Thus the metadata buffer layout, 8412-byte copy, HLOS→MSS_MSA assignment,
vendor CMD_META_DATA_READY sequence, status transition 2→3, and MSS→HLOS
return all succeeded on hardware. After the helper returned, the system
continued through `CB-WG n=4`, `CB-W1 sample=4`, and the remaining capture:
last `HB=4705`, Apple USB COM11 remained enumerated (status OK), no 900E
and no timeout/negative status. `IO80211Controller service=0` and
`AppleBCMWLANCore service=0` at sample 4 are still expected because AL
stops after metadata auth and does not share the 112 MiB modem region, load
MODEM.Bxx, or wait for `STATUS_AUTH_COMPLETE (0x4)`.

## AM — offline modem load manifest, DTB/budget audit and next-stage gates

No `w1=35` kernel mode, boot image or device boot was produced in this AM
round; `w1=35` is assigned later to the isolated 200908 A4 profile below.
The real-segment preflight cannot be made truthful on the current image: the
25 `MODEM.Bxx` payloads total 56,674,085 bytes and the ABL ramdisk window has
only 8,384,512 bytes of headroom (see below). A mode that checked only the
already-embedded `MODEM.MDT` would repeat AL and add no decisive evidence, so
the useful deliverable is the offline manifest, the real memory/budget audit,
and the verified next-stage gate.

### Independent stock-firmware audit

`scripts/cheeseburger_wifi_audit.py` now parses the raw stock `NON-HLOS.bin`
(FAT32), the appended PVT1 FDT and the AL run's payload/ADT/boot image. It
generates per-segment records, hashes, relocation/gap/cumulative fields,
negative tests and a memory-budget report. The generated manifest is
`E:\WindowsData\Project\ios16\img\ab-runs\wifi-al-persist\modem-load-manifest.json`
(32,951 B, SHA-256 `e36dc7810aba4afb65edffa9285752a4662efe44388ada5a8d1d8bc4809dcd9b`);
the canonical segment manifest hash is
`419f45b577a32858241e786d43428580497cc579c866a130648842e70eda8448`.

Stock `MODEM.MDT` (8412 B, SHA-256
`f1c05dbcbf988d447de30ad7dcb620f029bf13c00940cf8908ae87019500aae1`) is
`MODEM.B00` (1012 B = ELF header + 30×32-byte phdr table) + `MODEM.B01`
(7400 B); there are 27 `MODEM.Bxx` files totaling 56,682,497 bytes. The MDT
has 30 phdrs, of which indices 2..29 are 28 loadable `PT_LOAD` records and 25
carry file payloads (56,674,085 bytes). Indices 15, 19 and 29 have
`filesz=0` and are pure `memsz` zero-fill (3 records). `sum(filesz)=0x0360c725`,
`sum(memsz)=0x06f155f1` (116,479,473 B), total `memsz-filesz` zero-fill
=59,805,388 B. Sorted load segments span `0x8d000000..0x94000000`
(`span=0x07000000`, 112 MiB), with nonzero inter-segment gaps totaling
`0x0eaa0f` (961,039 B), equal to `span - sum(memsz)`. Entry is `0x8d000000`
inside segment index 2. All 28 load records have `p_flags` bit 27 set
(relocatable) and the lowest has `p_align=0x100000`; with region start
`0x8d000000`, `base_addr=0x8d000000`, relocation delta is zero and all 28
`relocated_address` values equal their original `p_paddr`.

Per vendor `peripheral-loader.c:517-518,721,835-855,1002-1024` and
`pil-msa.c:798-814`, load order is the sorted segment list; each segment copies
`filesz` bytes, zeroes `memsz-filesz` bytes (including the full zero-fill for
indices 15/19/29), and calls `verify_blob` with `seg->sz` (=`memsz`), not the
file length or address span. The resulting `RMB_PMI_CODE_LENGTH` sequence has
28 calls, starts with `RMB_PMI_CODE_START=0x8d000000` and
`CMD_LOAD_READY=2` once, and ends at `0x06f155f1`.

### FDT, XNU/UEFI and runtime-window audit

The actual appended PVT1 DTB in the AL image (SHA-256
`53ce0056760e48b9dfedcb268f0f7cd5534139153946f9d7bb310af652359ec0`)
resolves `/soc/qcom,mss@4080000/memory-region` to
`modem_region@8cc00000 reg=<0x8d000000 0x07000000>` and the nested
`qcom,mba-mem@0` memory-region to
`pil_mba_region@94100000 reg=<0x94500000 0x00200000>` (the node-name suffixes
are stale; only `reg` was used). The other `reserved-memory` reg ranges are
`removed_regions 0x85800000+0x3700000`, `spss 0x8ab00000+0x700000`,
`pil_adsp 0x8b200000+0x1e00000`, `pil_video 0x94000000+0x500000`,
`pil_slpi 0x94700000+0xf00000`, `pil_ipa_gpu 0x95600000+0x100000`,
`splash 0x9d600000+0x2400000` and `ramoops 0xac000000+0x200000`. Pairwise
reserved-memory overlaps and overlaps with the audited runtime windows are
empty. The payload ADT reports `dram-base=0x80000000`, `dram-size=0x1fccc0000`;
the AL runtime log reports the XNU window `0x180004000..0x280004000`, while
the firmware FD is `0xd0000000+0x600000`, `dtb_store=0xd0007ff8+8`, the ABL
initrd is `0x809ff800..0x855ff800` (payload 0x04c00000) and the live DTB is
`0x807ff000..0x809ff000`. None touches `modem_mem` or `pil_mba_mem`.
`outside-unused-pil=1` is absent from the XNU command line, so DarwinBoot's
`ReleaseOutsideUnusedPil` is false and the PIL carveouts are not added to the
outside-free list. The `CB-WN firmwareSpanOutside=1` message is emitted by
`w1Smem()` at sample 4 *after* `w1MssMbaStart()` and is only a log; a later
load stage must still perform its own pre-gate and must not use that log as a
substitute for DTB/ownership checks.

### ABL ramdisk budget and why no AM image was packed

ABL's live window (`abl_ramdisk_top=0x85600000`, padding 0x800, 2 MiB live
DTB + 0x800, DRAM base 0x80000000) permits at most 88,076,288 bytes of
ramdisk payload. The AL payload is 79,691,776 bytes (headroom 8,384,512 B;
FAT free bytes 19,122,176 B; the payload volume after stripping all FAT
free space is still 60,569,600 B). The 25 file segments need
56,674,085 bytes: adding them to the current payload would require
136,365,861 B (over by 48,289,573 B), and even after stripping FAT free
space 117,243,685 B exceeds the ABL maximum by 29,167,397 B. zlib-9 produces
29,989,394 B for the segment payload, still above the theoretical 27,506,688
B available after stripping the current FAT slack. (LZMA-6 gives 24,979,796 B,
but XNU has no LZMA decoder here, the payload volume/packing would have to be
resized, and the boot payload FAT is not readable by XNU after handoff; data
must instead be in the kernel image or a mapped reserved region.) The actual
AL boot image audit confirms one embedded `MODEM.MDT`, one `MBA.MBN`, zero of
25 `MODEM.Bxx` payloads present, and `precheck_ready=false`. Hence no
manifest-only AM image is presented as a real-segment preflight.

### Vendor next-stage contract (not executed)

Per `peripheral-loader.c:324-392,992-1078` and `pil-msa.c:824-864`, the
self-auth path after AL's `init_image` is:

1. `mem_setup` is a no-op here (no `qcom,pas-id` / `qcom,pil-mss-memsetup`).
2. **Share** `0x8d000000+0x07000000` via
   `pil_assign_mem_to_subsys_and_linux`: source `[VMID_HLOS]`;
   destinations `[{HLOS,RW},{MSS_MSA(0xF),RW}]` (two destinations). The
   existing `cbScmAssignMbaInPage()` is single-destination and must not be
   reused as if it could perform this share. The QCPE ABI is `0x1117`
   with x2=batch phys, x3=batch bytes, x4=source list phys, and x5
   pointing to the extra-argument u64 array `{source_bytes, dest_phys,
   dest_bytes, 0}` (see `scm_qcpe.c:756-789` and
   `secure_buffer.c:293-355`); the new generic helper lays out the same
   page with one source and two destination entries.
3. Load the 28 sorted segments (filesz copies plus `memsz-filesz` zeroing;
   zero-only 15/19/29), calling `verify_blob` with each `memsz`; total
   `RMB_PMI_CODE_LENGTH=0x06f155f1`, `CODE_START=0x8d000000`,
   `CMD_LOAD_READY=2` once. No Q6 reads are allowed after MBA-ready and
   no HALT writes are used.
4. **Handoff to MSS after successful segment loading.** Vendor calls
   `pil_reclaim_mem(desc, region_start, size, desc->subsys_vmid)` with
   `subsys_vmid=0xF`: sources `[HLOS,MSS_MSA]`, destination
   `[MSS_MSA,RW]`. This removes HLOS and transfers the modem region to
   MSS (`hyp_assign=false`). It is **not** a return to HLOS.
5. `auth_and_reset=pil_msa_mba_auth` polls `RMB_MBA_STATUS` for
   `STATUS_AUTH_COMPLETE (0x4)` for up to 10 s (50 µs poll), then always
   returns the 1 MiB MBA allocation from source `[MSS_MSA]` to
   destination `[HLOS,RWX]` and frees it. On auth success the modem region
   remains MSS-owned. On auth failure `pil_boot`'s
   `err_auth_and_reset` path calls `pil_assign_mem_to_linux` from the
   **MSS-only** source `[MSS_MSA]` to `[HLOS,RWX]`; this is a distinct
   request from shared-state rollback.
6. Failure and rollback classification:
   - Share failure before any transfer leaves `hyp_assign=false`; the
     vendor skips multi-source rollback and returns. The flow is terminal
     and does not retry.
   - If segment loading fails after a successful share, or in a dedicated
     share+return-only experiment, vendor `pil_reclaim_mem(...,
     VMID_HLOS)` uses sources `[HLOS,MSS_MSA]` and destination
     `[HLOS,RWX]`.
   - A failed or ambiguous handoff/reclaim/ownership result must isolate
     immediately and stop; never issue a blind retry or touch the range
     while its owner is unknown.
7. Keep the three buffers distinct:
   - **MDT metadata** `0x94600000+0x3000`: HLOS -> MSS -> HLOS (AL
     completed this path).
   - **MBA/DP** `0x94500000+0x100000` (no DP on this board): current reset
     setup leaves it MSS-owned; auth completion/failure returns
     MSS-only -> HLOS RWX.
   - **Modem image** `0x8d000000+0x07000000`: share HLOS ->
     {HLOS,MSS}; successful segment load handoff -> MSS-only; auth
     failure MSS-only -> HLOS RWX.

Full MPSS service and QMI WLFW service 0x45/icnss must become ready
before any Wi-Fi service claim.

### Next meaningful stage (requires separate approval)

Do not combine the unverified 112 MiB share and a full modem load in one
device run. The host-tested core now models both the full vendor ownership
state machine and an independent **share+reclaim-only** flow (no segment
copies, no RMB writes, no `CMD_LOAD_READY`, no full baseband start). A
device experiment using that flow still requires explicit approval plus a
runtime preflight proving the reserved range is unused and reversible;
otherwise the safe deliverable remains offline validation only. Segment-byte
delivery design (compressed kernel blob plus a bounded device decoder, or
another approved local transport) must be validated separately before the
first segment-load test.

## AN — multi-VM SCM core and packed-payload feasibility (offline only)

No device boot, no SCM call, no modem-region write, no segment copy and no
Data/OTG change was performed in this round. AL (`w1=34`, `f9f32932`) remains
the last device baseline.

### QCPE request construction and ownership state machine

`drivers/CheeseburgerInput/CheeseburgerMssLoadCore.h` is a host-testable
pure core for the seven-argument `MEM_PROT_ASSIGN_ID (0x16)` call. It keeps
the previously qualified page offsets (`range=0`, `source=64`,
`destination=128`, `extra=256`) and builds both the legacy one-source/
one-destination request and the vendor multi-VM forms:

- share modem: `[HLOS] -> [HLOS RW, MSS_MSA RW]`;
- shared rollback/share+return: `[HLOS, MSS_MSA] -> [HLOS RWX]`;
- post-load handoff: `[HLOS, MSS_MSA] -> [MSS_MSA RW]`;
- post-handoff auth failure or MBA return: `[MSS_MSA] -> [HLOS RWX]`;
- MDT allocation: `[HLOS] -> [MSS_MSA RW]`.

`MssLoadFlow` models the vendor sequence and stops after any unknown or
failed ownership result. `ShareReclaimFlow` is the bounded share+return-only
shape for a future AN diagnostic. Its `init()` requires an explicit confirmed
HLOS ownership argument; range alignment, DRAM membership, a reserved-memory
node or exclusion from the XNU window do not prove ownership. An unconfirmed
owner is rejected before any request can be emitted.

The existing `NativeCheeseburgerInput.cpp` single-target helper now calls the
same core layout function, preserving the AL `0x1117` page/register layout
while exposing `cbScmMemProtInPage` for future multi-VM callers. No new w1
mode or default-path hardware action was added. Host mock coverage checks
normal success, share rejection, shared rollback, handoff/reclaim failure,
post-handoff auth failure, timeout/ambiguous auth, MBA and modem return
failures, and immediate isolation without retry.

### Real FAT/ABL packed-payload measurement

An offline prototype used the actual AL payload FAT, the stock 25
`MODEM.Bxx` payloads, host `TianoCompress`, and `scripts/unixnu/ramdisk.py`
(`UNXNFAT1`/1 MiB chunks):

- AL logical payload files: 59,926,592 B; 25 segment file payloads:
  56,674,085 B; 4 KiB-aligned segment bundle: 56,729,600 B;
- inner Tiano segment bundle: 30,671,496 B in 55 chunks, SHA-256
  `0e0e4f56282f5af94ad1930b7b367d12d4ea54538736f8e026f8fc891541ee8d`;
- simulated kernel with an appended segment blob: 88,584,840 B (this is a
  size/budget simulation, not a valid Mach-O or bootable kernel);
- 128 MiB logical FAT packed to 43,481,976 B outer UNXNFAT1, leaving
  44,594,312 B under ABL's 88,076,288 B ramdisk cap;
- outer decode matched the logical FAT byte-for-byte; all non-kernel payload
  files (Data seed, trust cache, GPU addon, ADT and config) were unchanged;
  every one of the 25 extracted segment SHA-256 values matched after the
  outer decode, FAT readback and inner decode.

Reports are outside Git at
`E:\WindowsData\Project\ios16\img\ab-runs\wifi-al-persist\an-packed-payload-report.json`
and `an-segment-bundle-report.json`.

This does **not** make a packed boot image bootable yet. The current
`CheeseburgerBootMemoryDxe` exposes the ABL initrd as a raw block device and
does not recognize `UNXNFAT1`; `UniXNURamDiskDxe` is not in the
`cheeseburger.fdf` and depends on the Mu-Silicium entry HOB rather than
`PcdDeviceTreeStore`. DxeCore does publish `EFI_DECOMPRESS_PROTOCOL` (Tiano;
`SCRATCH_DATA=13,376` B on the build host), so a future firmware change can
reuse it with a 1 MiB chunk cache for the outer payload. Separately, the
kernel has no Tiano decoder; the packed segment blob must either be decoded
by a trusted boot-stage component into a validated destination before
handoff, or use a separately audited bounded kernel decoder. Until that
device path exists, no truthful AN boot image is built and no segment-load
experiment is run.

## Scheme A0/A1 — read-only modem partition and NON-HLOS FAT audit (offline)

The first LUN0/A1 audit used only existing local captures and made no device
access. A later explicitly authorized recovery-ADB A0 pass read only the
parent disk's GPT metadata blocks; no modem body, partition write,
Data/OTG change or image-packing change was performed.

### A0 evidence status

The existing LUN0 capture `img/sda-gpt-head.bin` and backup tail
`img/ab-runs/persistent-channel-20261213/gpt-tail.bin` pass header/entry CRC
and primary/backup equality checks at 4096-byte LBAs. LUN0 is 29,763,584
blocks (121,911,640,064 B), has 14 partitions (`ssd`, `persist`, `cache`,
`misc`, `keystore`, `frp`, `oem_dycnvbk`, `oem_stanvbk`, `param`,
`reserve1`, `reserve2`, `config`, `userdata`, `userdata_ios`) and contains
**no `modem` partition**.

`img/android-dmesg-ramoops.txt` shows six direct-access UFS LUNs
(`sda`..`sdf`) with partition layouts. On 2026-12-27 an explicitly authorized
TWRP recovery ADB pass resolved both `/dev/block/by-name/modem` and
`/dev/block/bootdevice/by-name/modem` to `/dev/block/sde10`; its sysfs realpath
is `/sys/devices/soc/1da4000.ufshc/host0/target0:0:0/0:0:0:4/block/sde/sde10`
with parent disk `/sys/devices/soc/1da4000.ufshc/host0/target0:0:0/0:0:0:4/block/sde`
(SCSI address `0:0:0:4`, LUN 4, 4096-byte logical blocks, 1,048,576-block /
4,294,967,296-byte disk).

Sysfs reports partition number 10, `start=14416` 512-byte units
(7,380,992 B → first logical LBA 1802), and `size=225280` 512-byte units
(115,343,360 B = 28,160 × 4096 B → last logical LBA 29961). The unique GPT
`modem` entry is index 10 and matches those sysfs bounds. Primary and backup
GPT header/entry CRCs, 64-entry tables, primary/backup byte equality, GUID
and name uniqueness, non-overlap and usable-range checks all pass. Entry 47
is type-GUID zero with residual bytes in its remaining fields; per UEFI it is
an unused slot and is ignored while the primary and backup entry tables must
still match byte-for-byte. This LUN contains the `modem` partition; the
earlier LUN0 capture remains a negative sample with no `modem` entry.

The A0 pass read only seven metadata blocks (28,672 B total: MBR, primary
GPT header and two entry blocks, backup GPT header and two entry blocks).
The host report is outside Git at
`E:\WindowsData\Project\ios16\img\ab-runs\a0-modem-evidence-20261227\a0-modem-gpt.json`
(SHA-256 `303e3be6b61478dd0902fed2568283d1a4208d803ab746750295121de007273e`);
it contains no ADB serial (confirmed absent). A0 is **resolved**; no firmware
body or filesystem was read, and A2 still requires a separate explicit
instruction.

### A1 offline FAT validation

`scripts/cheeseburger_modem_ufs_audit.py` is a bounded, read-only GPT and
FAT16/FAT32 parser. It rejects bad BPB geometry, sector misalignment, FAT
mirror disagreement, out-of-range/looping cluster chains, chain/file-size
mismatch, data beyond the supplied bytes, ambiguous/duplicate target names,
bad GPT CRCs, overlapping partitions and primary/backup disagreement.
`tests/build/test_cheeseburger_modem_ufs.py` covers valid fragmented FAT,
allocation/translation, truncation at used bytes, out-of-range cluster, loop,
mirror fault, duplicate names, wrong version, bad boot signature, GPT backup
fault, overlap and duplicate names.

The stock `NON-HLOS.bin` (111,333,376 B, SHA-256 `75ff67a0...b8cb732d`) is
FAT16 with 4096-byte sectors, 4 sectors/cluster (16 KiB clusters), two FAT
copies and 512 root entries. Its BPB declares 28,160 sectors but the supplied
image contains 27,181 sectors: 979 trailing sectors (4,009,984 B) are not
present. Every reachable directory/file extent is still inside the source
(the last live cluster ends exactly at byte 111,333,376), and any truncation
that cuts a used cluster is rejected.

The read-only walk finds 410 files and 72 directories (409 files under
`IMAGE`, 105,398,107 B total). The 27 `MODEM.Bxx` files total 56,682,497 B;
`MODEM.MDT` is 8412 B SHA-256 `f1c05dbc...00aae1`, `MBA.MBN` is 230,056 B
SHA-256 `1ed9ea23...f0e66e`, and `WLANMDSP.MBN` is 3,388,504 B SHA-256
`33efa6a7...f4fb0`. All 25 segment payloads match the existing AM manifest,
and all 410 file hashes were cross-checked against an independent reader.

Stock `IMAGE` has 13 duplicate basename groups (`CPE_9340.B01/B03/B05/B06/
B07/B09/B11/B13/B15/B16/B18/B20/MDT`). Twelve pairs are byte-identical; the
two `CPE_9340.MDT` entries (clusters 739 and 6481) differ in SHA-256, so a
filename-only lookup of that name is ambiguous. The required target names
are unique; the parser reports duplicates and refuses ambiguous resolution.
`VERINFO/VER_INFO.TXT` reports modem build
`MPSS.AT.2.0.c4.7-00070-8998_GEN_PACK-2.271073.1.277412.1`, meta build
`MSM8998.LA.1.1.c6-00017-STD.PROD-1.271073.1.277412.1`, timestamp
`2020-12-03 03:28:31` and Version `1.0`. The full report is outside Git at
`E:\WindowsData\Project\ios16\img\ab-runs\a0-a1-modem-20261227\nonhlos-fat-audit.json`.

### A0 host-side read-only collector (implemented and executed once in recovery)

`scripts/cheeseburger_a0_modem_probe.py` is the host-side collector for an
already-authorized same-device recovery ADB session. It never calls
`fastboot`, `adb root`, mount, reboot, write, or read the modem partition
body. It uses `adb -s SERIAL exec-out` only for `readlink -f`, small sysfs
`cat` attributes, and bounded `dd` reads of the parent disk's GPT metadata
blocks. `dd` is run as `dd ... 2>/dev/null` on the device so recovery ADB
implementations that merge stderr into `exec-out` cannot contaminate stdout;
every `subprocess.run` has a finite 30 s default timeout and reports a
timeout/nonzero status explicitly. The required command is:

```text
python scripts/cheeseburger_a0_modem_probe.py --serial <RECOVERY_SERIAL> --output <host-report.json>
```

Acceptance is strict: both configured `by-name/modem` paths must exist and
resolve to the same `/dev/block/sdXk`; sysfs `partition`, `start`, `size`,
parent disk, SCSI address/LUN, logical block size and disk capacity must
match; sysfs 512-byte sectors are converted to logical-block LBAs; the
partition size must be `0x6e00000` (115,343,360 B = 28,160 × 4096 B) as
confirmed by the read-only fastboot query. The tool then reads only LBA 0
(MBR), LBA 1 (primary GPT header), primary entry table, the last LBA
(backup GPT header), and the backup entry table, caps every read, verifies
that all metadata is outside `[first_usable_lba,last_usable_lba]`, and
reuses `audit_gpt` for primary/backup CRC, table, GUID, unique-name,
non-overlap and boundary consistency. It additionally checks that the
single GPT `modem` entry's index and start/end match sysfs. Partition and
parent-disk sysfs realpaths must satisfy `dirname(part_sysfs) == disk_sysfs`
so a mismatched SCSI parent path cannot be accepted; every `dd` result must
have the exact expected byte count (short reads and extra bytes both fail,
with no truncation). Fastboot's `partition-type:modem=raw` is treated only
as bootloader reporting and is not used as filesystem evidence; the report
deliberately sets `filesystem_verified=false` and `firmware_body_read=false`.

Mock tests in `tests/build/test_cheeseburger_a0_modem_probe.py` cover the
valid path, missing/disagreeing aliases, sysfs path/number/size/LBA
mismatches, full sysfs parent-path conflicts, bad primary/backup GPT data,
entry-table overlap, zero-type residual unused entries, missing modem entry,
forbidden-command absence, transport argv/timeout, short and oversized `dd`
results, nonzero return, timeout failure, and the existing LUN0 negative
sample. The mock suite makes no ADB or device calls.

### A2 bounded read-only LUN 4 check (implemented and verified once on device)

`drivers/CheeseburgerUfs/NativeCheeseburgerUfs.cpp` now has a separate,
default-off `cufsmodem=1` path. The default boot arguments are unchanged and
`cufsro`/`cufs` retain their existing behaviour. When `cufsroot=1` and
`cufsmodem=1` are both present, the check runs only after LUN 0 root storage
and the SHNGROOT manifest are online, reusing the already-installed transport;
a modem-check failure does not take the root media offline. With
`cufsmodem=1` alone, the controller queue is restored after the one bounded
check.

The runtime contract in `CheeseburgerUfsProtocol.h` is tied to the A0/A1
evidence without storing the partition's unique GUID: LUN 4, 1,048,576 disk
blocks, GPT entry index 10 named `modem` at LBAs 1802..29961 (28,160 blocks,
115,343,360 B), and 4096-byte logical blocks. The FAT16 binding is the
verified 4096-byte sector / 4-sector cluster volume: reserved 1, two FAT
copies, 512 root entries, FAT size 4 sectors, 28,160 total sectors. The
expected build identifiers come from the A1 `VERINFO/VER_INFO.TXT` audit.

A successful run performs only these read operations:

1. `READ CAPACITY(10)` on LUN 4 and exact disk/block-size validation.
2. Primary and backup GPT headers and both 64-entry tables (six blocks):
   header/table CRCs, primary/backup byte equality, unique GUID/name,
   usable-range and non-overlap checks, and the single exact `modem` entry.
3. The partition BPB at LUN 4 LBA 1802 (one block).
4. The fixed FAT root directory at LBA 1811 (four blocks) and the unique
   `VERINFO` directory entry.
5. Cluster 6792's directory (four blocks) and the unique `VER_INFO.TXT`
   entry.
6. Cluster 6793's one-cluster version file (four blocks), requiring no NUL
   bytes and the exact `modem` and `Meta_Build_ID` strings from A1.

The complete success path is 9 SCSI commands (one capacity query and eight
block reads) and 19 data blocks. The diagnostic enforces hard limits of 12
commands and 24 blocks, copies at most one 16 KiB cluster to a temporary
buffer, and takes the existing `lock_` for each bounded batch. It does not
read the MBR, FAT tables, directory/file cluster chains, the `IMAGE` directory,
firmware bodies or any other partition. It issues no writes,
`SYNCHRONIZE CACHE`, SCM request, modem power/reset operation or remote-start
request, and does not change Data or OTG state. A version file larger than one
cluster is deliberately rejected in A2; bounded FAT-chain walking belongs to
A3.

Properties are published at `ufs-modem-check-requested`,
`ufs-modem-check-stage`, `ufs-modem-gpt-ok`, `ufs-modem-fat-ok`,
`ufs-modem-version-ok` and `ufs-modem-read-only`. The concise log line is
`CUFSMODEM ok=<0|1> stage=<n> reads=<n> blocks=<n> gpt=<0|1> fat=<0|1>
ver=<0|1> build=<expected|unverified>`. Stage meanings are: 0 pass; 1 LUN 4
capacity/geometry; 2 primary GPT header; 3 primary table; 4 backup
GPT/table/entry; 5 BPB; 6 root directory; 7 `VERINFO` directory; 8 version
file/Build IDs; 9 internal buffer/transport state; 10 transport bring-up.
Failures are non-fatal and never retried in the same boot.

`tests/macos/cheeseburger_ufs_protocol_host.cpp` exercises valid GPT and FAT
input plus corrupt header CRC, duplicate modem name, shifted partition bounds,
bad BPB, cluster LBA conversion, duplicate directory entry and altered build
identifier rejection. The driver compiles with the pinned 20G81 storage ABI
using `-Wall -Wextra -Werror` and passes the arm64 object audit.

A single explicitly authorized `fastboot boot` on 2026-12-27 used
`cheeseburger-038976cf-20g81-a2-cufsmodem.img` (81,383,424 B, SHA-256
`99d8ac02e5a628766b2b193dff52a3caa675e04df983bebe99499f0ad327db17`,
`cufsroot=1` + `cufsmodem=1`, `debug=true`, `serial=true`, existing 40 GiB
persistent Data seed and GPU add-on). The command returned 0 in 12.161 s; no
flash, erase, partition write, Data reset or OTG change was issued. A 300 s
CDC capture received 7,381 frames and recorded:

- `CheeseburgerUfs: CUFSMODEM ok=1 stage=0 reads=9 blocks=19 gpt=1 fat=1 ver=1`
  with build `MPSS.AT.2.0.c4.7-00070-8998_GEN_PACK-2.271073.1.277412.1`;
- `SHNGROOT v1 with 2 block window(s)`, both windows published, followed by
  `Data store mode=2 lba=19015354 blocks=10486081 bytes=42950987776` and the
  persistent RAM-block state line;
- heartbeat IDs 2..4666 (4,665 unique, no gaps), all `stage=18 err=0`; the
  last sample has `cpu=on=8`, `ui=stg=11` and `live=1/1/1080x1920`;
- zero `panic(`, `Kernel trap`, `Kernel data abort`, `Undefined kernel`,
  `CUFSROOT FAIL` and `900E` matches.

After capture, `fastboot devices` was empty and the Apple USB CDC device was
still enumerated as `COM11`. Evidence is outside Git at
`E:\WindowsData\Project\ios16\img\ab-runs\a2-cufsmodem-038976cf-20261227-1457\on-device-20261227-150055\`:
`com.txt` SHA-256 `80934a04e47036bde5176e91bfb877a1fd2b497edb03401f04be34386c005fd1`,
`com.raw` `2725bae5a4c9d8c8871ac46307c4e93af3fe064a3d67afdc48ae00abd2eb516f`,
`key-lines.txt` `d991061c02388fcf292e0995fe22e68b7a232b5c27a745e2882e9b84dbfa37aa`
and `summary.json` `4ed50d84289cd291d9321577a2818c00b01510fd25e9ce65173c3c704ba44b7a`.
A2 is limited to the GPT/BPB/version-file read check; firmware segment loading
remains A3/A4 work and no SCM or modem load was performed here.

### A3 full 25-file read/hash diagnostic (hardware-tested; stopped at stage 6)

`cufsmodemverify=1` adds a default-off, detached-thread diagnostic for the
next verification step. It requires `cufsroot=1`, `cufsmodem=1`, a passed A2
check and online root storage. It starts only after both SHNGROOT windows have
been published, waits 5 seconds for the root/Data services to settle, and then
runs in a normal yielding kernel thread. It does not delay `start()` or hold
`lock_` for hashing; every 64 block reads it calls `IOSleep(1)` so root/Data
I/O can interleave.

The fixed manifest is generated by `scripts/cheeseburger_modem_manifest.py`
from the audited AM `modem-load-manifest.json` (canonical segment-manifest
SHA-256 `419f45b577a32858241e786d43428580497cc579c866a130648842e70eda8448`).
`CheeseburgerModemManifest.h` is the only committed form of that manifest: it
contains 25 unique file names, their 11-byte FAT 8.3 aliases, sizes and
SHA-256 values, with no firmware bytes. Totals are enforced at compile time:
25 files, 56,674,085 bytes, largest file `MODEM.B12` = 18,860,848 bytes.

On the stock partition the A3 read path is bounded as follows:

1. Re-read and validate the LUN 4 FAT16 BPB.
2. Read both 16 KiB FAT copies in one 8-block read at LBA 1803 and require
   byte-for-byte equality.
3. Read the 4-block root directory at LBA 1811 and locate the unique `IMAGE`
   directory entry.
4. Walk the `IMAGE` directory chain (bounded to 64 clusters), match all 25
   required short names, reject duplicate targets, and require regular-file
   attributes and exact sizes from the fixed manifest.
5. For each file, follow its FAT16 cluster chain with exact
   `ceil(size / 16384)` clusters, rejecting loops, bad/reserved entries,
   short chains and extra clusters. One complete file at a time is copied to
   ordinary staging memory (maximum 18,860,848 B), hashed with SHA-256, and
   compared with the fixed digest. The buffer is reused for the next file and
   all buffers are freed before the summary.

For the stock one-cluster `IMAGE` directory this is expected to be **3,478
SCSI commands and 13,913 data blocks**: 17 metadata blocks (BPB, FAT mirrors,
root directory, `IMAGE` directory) plus 3,474 file clusters / 13,896 blocks. The
diagnostic enforces hard limits of 4,096 commands and 16,384 blocks. The fixed
additional buffer budget is **18,910,000 B**: 32 KiB FAT mirror buffer + 16 KiB
directory/read buffer + 18,860,848 B one-file staging buffer; the existing
UFS DMA allocation is separate. There is no whole-set 56.7 MiB allocation.

The diagnostic stops at the first mismatch and never retries. It issues no
writes, `SYNCHRONIZE CACHE`, SCM request, modem-region share, `MODEM.Bxx`
load, Q6 read or remote-start operation, and does not change Data or OTG.
Properties are `ufs-modem-verify-requested`, `ufs-modem-verify-ok`,
`ufs-modem-verify-stage`, `ufs-modem-verify-files`, `ufs-modem-verify-bytes`,
`ufs-modem-verify-reads`, `ufs-modem-verify-blocks`,
`ufs-modem-verify-elapsed-us`, `ufs-modem-verify-peak-bytes`,
`ufs-modem-verify-failed-file`, `ufs-modem-verify-failed-attributes`,
`ufs-modem-verify-failed-size`, `ufs-modem-verify-failed-cluster`,
`ufs-modem-verify-expected-size`, `ufs-modem-verify-cluster-max` and
`ufs-modem-verify-metadata-mask`. Stage values are: 0 pass; 1 prerequisite or
skipped request; 2 buffer allocation; 3 BPB/FAT read or mirror mismatch;
4 root directory/`IMAGE`; 5 `IMAGE` directory chain; 6 target coverage or
metadata; 7 segment chain/read/budget; 8 SHA-256 mismatch; 9 thread start.
The log emits one start line, one compact per-file line (`CUFSMODVFY f=...
name=... size=... clusters=... reads=... blocks=... us=... hash=1`) and one
`CUFSMODVFY done` summary.

The host protocol test checks the 25-entry manifest, its total/max values,
the expected stock cluster/read counts, FAT16 table traversal, bad/reserved
entries and out-of-range clusters. Windows `tests/build/test_cheeseburger*.py`
is 96/96; Mac passes the same 96-check set (the two external-sample checks are
skipped by design) plus `test_cheeseburger_ufs_protocol.py` and
`test_cheeseburger_usb_policy.py`. The pinned 20G81 driver build passes with
`-Wall -Wextra -Werror` and a zero-byte compile log.

An A3 diagnostic image was packed from commit `9bb1c71d` outside Git at
`E:\WindowsData\Project\ios16\img\ab-runs\a3-cufsmodemverify-9bb1c71d-20261227-1542\cheeseburger-9bb1c71d-20g81-a3-cufsmodemverify.img`
(81,383,424 B; SHA-256
`8f66f45727b6a85333bac81ff041b35ce0c729ae0b55282d22d848d31a84ac28`).
Its command line is 1018 B + NUL = 1019/1024 and contains `cufsroot=1`,
`offline-scaler-cpu=1`, `cufsmodem=1`, `cufsmodemverify=1`, with no `w1=`.
The pack/verify report has payload `58509e50...d493b178`, embedded kernel
`ca98cde7...eaf720`, ADT `423b5c7a...c0db29`, trust cache `b49eef61...87290`
and all payload/kernel/ADT/trust mapping checks true. The ADT logging properties
are `debug=1`, `sinks=2`, `serial=1`; the embedded kernel contains all
`CUFSMODVFY` format strings, `ufs-modem-verify-*` properties and the manifest
entries, and the UFS `-Werror` compile log is zero bytes.

A single authorized A3 `fastboot boot` on 2026-12-27 returned 0 in 12.198 s.
After a 300 s CDC capture (6,743 UXNL1 frames; two USB capture gaps did not
affect the A3 lines), the complete A3 output was:

```text
CUFSMODVFY start files=25 bytes=56674085 peak=18910000 max-reads=4096 max-blocks=16384
CUFSMODVFY done ok=0 stage=6 files=0/25 bytes=0 reads=4 blocks=17 us=25952 peak=18910000 failed=13 reason=target-metadata
```

The four completed reads / 17 blocks are the BPB (1), both FAT16 mirrors (8),
root directory (4) and `IMAGE` directory (4). Thus the BPB, FAT mirror
equality, root `IMAGE` lookup and `IMAGE` directory read succeeded, and target
13 (`MODEM.B14`) was rejected during directory metadata validation before the
file loop: no file byte read, cluster-chain walk or SHA-256 comparison ran.
This build did not log the actual `MODEM.B14` attributes/size/first-cluster or
the failing sub-condition, so the failure is a real mismatch against the fixed
AM manifest metadata but must not yet be attributed to a specific field or to
a corrupt hash.

The system remained stable and on the desktop: heartbeat IDs 2..4762 (4,761
unique, no gaps), all `stage=18 err=0`, last `cpu=on=8`, `ui=stg=11`,
`live=1/1/1080x1920`; zero panic/trap/abort/undefined/900E; `Data store
mode=2` and the persistent RAM-block line present. `fastboot devices` was
empty and Apple USB `COM11` remained enumerated after capture. Per the stop
rule there was no retry, no SCM and no modem load. Evidence is under
`E:\WindowsData\Project\ios16\img\ab-runs\a3-cufsmodemverify-9bb1c71d-20261227-1542\on-device-20261227-155032\`:
`com.txt` SHA-256 `c2153f3085e163b63024e5009f170d15b433a444fa1cc0d6afb973a3ad323a5e`,
`summary.json` `5ab767b3533863a235272c4a996acd7a1923acd31cc944a0c36cdc927eb0944d`
and `key-lines.txt` `b23cb4d2e3e4fcf2e05a447ae0f79b8ff936ddb8d81aa6b72d45675fc6c11403`.

The following metadata-detail implementation addresses that stop point. On
the first rejected target it classifies the failure as `target-attrs`,
`target-size` or `target-cluster`, logs `CUFSMODVFY detail f=... name=...
attr=0x.. attr-bad=.. size=.. expected-size=.. size-bad=.. cluster=..
cluster-max=.. cluster-bad=.. mask=..`, and publishes the actual/expected
values plus mask bit 0=attributes, bit 1=size, bit 2=cluster. The pure mask
helper has host negative coverage. A new diagnostic image was packed from
commit `edc17afd` at
`E:\WindowsData\Project\ios16\img\ab-runs\a3-metadata-detail-edc17afd-20261227-1610\cheeseburger-edc17afd-20g81-a3-metadata-detail.img`
(81,383,424 B; SHA-256
`684151da6aa104f377719c94e3e73ba1a74cea77b7063f38f22d4287e9b84dc3`).
Its command line is again 1019/1024 bytes with `cufsroot=1`,
`cufsmodem=1`, `cufsmodemverify=1`; payload/kernel/ADT/trust verification
is all true.

The metadata-detail image was then tested once on 2026-12-27: `fastboot boot`
returned 0 in 12.217 s; the 300 s CDC capture received 6,115 frames with no
reported USB gaps and produced:

```text
CUFSMODVFY start files=25 bytes=56674085 peak=18910000 max-reads=4096 max-blocks=16384
CUFSMODVFY detail f=13 name=MODEM.B14 attr=0x20 attr-bad=0 size=1188 expected-size=1196 size-bad=1 cluster=2860 cluster-max=7037 cluster-bad=0 mask=2
CUFSMODVFY done ok=0 stage=6 files=0/25 bytes=0 reads=4 blocks=17 us=25277 peak=18910000 failed=13 reason=target-size
```

This resolves the ambiguity: the live `MODEM.B14` entry is a regular file
(`attr=0x20`), its first cluster 2860 is valid and exactly matches the offline
entry's first cluster, but its **size is 1188 rather than the offline AM
manifest's 1196 bytes** (`mask=2`, `target-size`). The file body was never
read and no hash comparison ran. The offline `MODEM.B14`'s final eight bytes
are `0000000000100000`, not all zero, so the 8-byte difference cannot be
dismissed as trailing zero padding. This is a live-partition versus offline
`NON-HLOS.bin` manifest discrepancy that must be reconciled from live metadata
and hashes before relaxing or changing the fixed manifest.

The system again remained healthy: heartbeat IDs 2..4803 (4,802 unique, no
gaps), all `stage=18 err=0`, last `cpu=on=8`, `ui=stg=11`,
`live=1/1/1080x1920`; zero panic/trap/abort/undefined/900E; `Data store mode=2`
and persistent RAM-block line present. After capture, `fastboot devices` was
empty and Apple USB `COM11` remained enumerated. Per stop policy there was no
retry, no SCM and no modem load. Evidence is under
`E:\WindowsData\Project\ios16\img\ab-runs\a3-metadata-detail-edc17afd-20261227-1610\on-device-20261227-163912\`:
`com.txt` SHA-256 `e718f71fa4d142125e6fefa7503d63193db2bcaf0ac5c7508c9ce9cce7975a13`,
`summary.json` `5c8907a5635f8987869805a1769bc4a1478e9d37fabd5aa75eb52377457fb78b`
and `key-lines.txt` `bf9fe2b0608bb6e13be44aaf4d6b45ed1ed2a74f21ed8d2aa872bbd769d063b7`.

The next minimal action is a read-only live metadata sweep of all 25 targets
and hashing of the live 1188-byte `MODEM.B14` (or obtaining a matching firmware
variant), then re-auditing the fixed manifest before any further A3 file-hash
run or A4 work.

### A3 supplemental read-only inventory (default-off, separate from strict A3)

`cufsmodeminspect=1` is a separate, default-off diagnostic; strict
`cufsmodemverify=1` remains unchanged. When both flags are present, strict A3
is selected and inspection logs `skip reason=strict-selected`. Inspection
requires `cufsroot=1`, `cufsmodem=1`, a passed A2 check and online root
storage. It runs from a detached thread after both SHNGROOT windows are
published, waits 5 s for root/Data services, and uses the same A3 read limits
(4,096 commands / 16,384 blocks), lock/queue timeout path and ordinary memory
only. Its additional buffers are bounded at 81,920 B: 32 KiB FAT mirrors +
16 KiB directory/read cluster + 16 KiB MDT capture + 16 KiB B00+B01 capture.
It never shares the 112 MiB modem window, issues SCM, writes a device block,
or touches Q6/OTG/Data.

One full root/IMAGE directory pass inventories all 30 required names: the 25
manifest segment files plus `MBA.MBN`, `MODEM.MDT`, `MODEM.B00`, `MODEM.B01`
and `WLANMDSP.MBN`. For each it records match count, attributes, first cluster,
actual size and expected size. A duplicate is counted across all directory
clusters and a missing name is reported only after the directory scan; missing
and duplicate are separate reasons. Structural faults (directory/FAT loop,
out-of-bounds cluster, non-regular file, unsafe size or chain shape failure)
stop before any file body is read. A positive size differing from the fixed
manifest is recorded and allowed to continue, so the live 1188-byte `MODEM.B14`
is inventoried without padding or truncation.

Streaming body order is `MBA.MBN`, `MODEM.MDT`, `MODEM.B00`, `MODEM.B01`,
`MODEM.B14`, the remaining 24 manifest segments, then `WLANMDSP.MBN`. Each
file is hashed over its exact logical length with no read beyond its final
allocated cluster; if the shared read budget cannot fit a later target it is
logged as `unread reason=budget` instead of being silently omitted. MDT is
parsed as little-endian ELF32, all program headers are logged, every manifest
file is mapped to its AM program-header index (with `p_filesz`, `p_memsz`,
live directory size, expected size and per-field checks), and PH14
(`p_filesz`/`p_memsz`, live `MODEM.B14` size) is called out explicitly. B00
and B01 are each hashed and the concatenated bytes are compared with the live
MDT. The live B14 digest is compared both to its full offline 1196-byte hash
and to the offline 1188-byte prefix hash
`c5a304989b99872bd0446f4922481a3db706bc324ec748101910050f32667fe6`; the
full hash cannot match when the logical length is 1188 and no prefix match is
reported as a full-file match.

The stock-size expected read path is 3,703 SCSI commands / 14,813 blocks:
4 metadata commands / 17 blocks plus 3,699 file clusters (3,474 manifest
clusters + 15 MBA + 1 MDT + 1 B00 + 1 B01 + 207 WLANMDSP) / 14,796 blocks.
The diagnostics log `CUFSMODINV start`, per-target `meta`/`auxmeta`,
`unread`, `hash`/`auxhash`, `b14`, all `ph`, `ph14`, `phmap`, `concat` and a
final `done` line. Properties cover `ufs-modem-inspect-requested/ok/stage`,
`read/total/unread`, `size-diffs/digest-diffs`, `reads/blocks/elapsed-us`,
`peak-bytes`, `failed`, `b14-size`, `b14-prefix-ok`, `b14-digest`,
`ph14-filesz/ph14-memsz` and `mdt-concat-ok`. A completed inspection may have
`ok=1` with recorded size/digest differences; structural errors return `ok=0`
at the failing stage.

The supplemental inventory image was packed from commit `923d3616` at
`E:\WindowsData\Project\ios16\img\ab-runs\a3-inspect-923d3616-20261227-1715\cheeseburger-923d3616-20g81-a3-inspect.img`
(81,383,424 B; SHA-256
`f19ec99aa29d37b31593d7dc09f682b7bc58f0128143ce0b8f7ba5853aa10649`).
The command line is 1019 B + NUL = 1020/1024 with `cufsroot=1`,
`offline-scaler-cpu=1`, `cufsmodem=1`, `cufsmodeminspect=1`, no
`cufsmodemverify` and no `w1=`. Payload is `d30e466f...afe04b7`, embedded
kernel `8e5b4f30...b8e8db2`, ADT `0c728b72...d7b2190cc`, and the verify
report has all payload/kernel/ADT/trust checks true; ADT logging is
`debug=1 sinks=2 serial=1`. The embedded kernel contains all `CUFSMODINV`
format strings and `runModemInspect`/`readModemInspectFile`; the UFS `-Werror`
compile log is zero bytes. Windows `tests/build/test_cheeseburger*.py` is
102/102 and the Mac host/driver checks pass. The image is packed but not
booted; an explicit hardware-test instruction is still required.

## A4 — isolated 200908 MBA/MDT authentication profile (w1=35)

### Old AL audit and retained fallback

The original AL baseline was built at commit
`f9f32932d94fd0143a4d545e85f7c98bbdcf3331` and packed at
`E:\WindowsData\Project\ios16\img\ab-runs\wifi-al-persist\cheeseburger-f9f3293-id-20g81-wifi-al-persist.img`
(81,383,424 B; SHA-256
`0e64814030748294ecd3ee9636686072936419ea9d5ebccdec64802f4587cfb2`).
Its payload kernel (`7ef00696b15df4c23cd74f686b9e8911be30d51b63f24f99e27d9e489d1a9bb5`)
contains the 201203 pair only: MBA.MBN 230,056 B
`1ed9ea23ed10195763ce5547686d62d3619424e37906785741416ef07ef0e66e`
once at `0x3aec0`, and MODEM.MDT 8,412 B
`f1c05dbcbf988d447de30ad7dcb620f029bf13c00940cf8908ae87019500aae1`
once at `0x73168`; neither 200908 blob occurs in that image. The archived
`legacy-al-embedded-scan.json` records those counts.

That older builder checked MBA only as an ELF in the 52 B..2 MiB size window
and recorded its digest without comparing it to a pinned value. It pinned the
old MDT size/hash, but the runtime `w1MssMdtAuth` checked only the 8,412-byte
length and the ELF header (`phoff=52`, `phentsize=32`, `phnum=30`,
`entry=0x8d000000`). It did not prove the MBA digest, the B00+B01 split,
the 30 program headers or the 28 loadable-segment boundaries. The successful
`CB-AM` hardware authentication (201203 firmware) therefore cannot be reused
as evidence for the live 200908 firmware, whose MBA and MDT digests both differ.

The original AL image and the strict A3 200908 verifier image remain outside
Git as rollback evidence. The A4 change does not alter default build
behavior or any device partition, and `w1=34` remains the old-profile selector when an old
AL-equivalent build embeds the 201203 pair. A4 images embed the 200908 pair
only, so `w1=34` is intentionally rejected on the A4 image.

### Same-version 200908 profile and build gating

New host-side metadata lives in `scripts/cheeseburger_mss_auth_profile.py`
with the no-firmware header `drivers/CheeseburgerInput/CheeseburgerMssAuthCore.h`.
The 200908 profile is derived from the audited OEM
`cheeseburger_23_O.01_200908_repack.zip` rescue image and pins:

- MBA.MBN 230,056 B, SHA-256
  `1aeb6aad7e5f08d48ce5d5fcef8efd86693a8ef9f718bc68f28b81c006325309`;
- MODEM.MDT 8,412 B, SHA-256
  `1f1161b535c3697f87637b21f5b4f6d5f161607909dad357d752eea18cc8ac68`;
- MODEM.B00 1,012 B, SHA-256
  `1cf9df57e7b0e107b4dcc14c66ba7652ff51a9fa67ffe2c1e615c9ae19e06917`;
- MODEM.B01 7,400 B, SHA-256
  `7308df54fdcc8d609e6170056f4d0f9823132bd1927e0a53a71704bd35193b83`;
- exact `B00 || B01 == MDT` equality;
- a 30-entry ELF32 program-header table with 28 loadable segments, 25
  file-bearing segments, zero-only indices `[15,19,29]`, PH14
  `filesz=memsz=1188`, PH17 `filesz=15683641, memsz=31154176`, span
  `0x8d000000..0x94000000`, `sum_filesz=56674141`,
  `sum_memsz=116483561`, `sum_zero_fill=59809420` and `gap_total=956951`.

The legacy 201203 profile is retained in the same table with its own full
MBA/MDT/B00/B01 digests, 1196-byte PH14, 15,683,577-byte PH17, `sum_filesz`
56,674,085, `sum_memsz` 116,479,473, `sum_zero_fill` 59,805,388 and
`gap_total` 961,039. Both the host validator and runtime `classifyPair()`
reject old-MBA/new-MDT, new-MBA/old-MDT, unknown digests and partial B00/B01
inputs. Host tests cover every mixed pair and each layout boundary.

`scripts/build-cheeseburger-input.py` accepts two mutually exclusive input
sets. The legacy set still uses `CHEESEBURGER_MBA_IMAGE` and
`CHEESEBURGER_MODEM_MDT` (optional B00/B01). The isolated 200908 set requires
all four variables `CHEESEBURGER_MBA_200908_IMAGE`,
`CHEESEBURGER_MODEM_MDT_200908`, `CHEESEBURGER_MODEM_B00_200908` and
`CHEESEBURGER_MODEM_B01_200908`. With no inputs all four image blob ranges
remain empty stubs and normal builds are unchanged. With 200908 inputs the
archive embeds
`_cb_mba_200908_image`..`_end` and `_cb_modem_mdt_200908_image`..`_end` once
each; `input-build-report.json` records the profile, B00+B01 equality, layout
summary and embedded counts.

### Runtime path and safety boundary

`w1=35` is a separate, default-off selector. It validates both embedded blobs
with runtime SHA-256 and the same 28-segment layout check, logs
`CB-AN n=4 auth profile=200908 ...`, and then follows the existing AL
split-release/early-RMB/late-RMB sequence. When `pbl=1` and `mba in {1,2}` is
observed, it calls the same metadata-only path with the 200908 MDT:

- metadata staging remains `0x94600000/0x3000`, the upper half of the 2 MiB
  `pil_mba_mem` pool, disjoint from the 1 MiB MBA at `0x94500000`;
- copy 8,412 bytes, `dsb sy`, read back all bytes, then release the CPU map;
- one `MEM_PROT_ASSIGN` HLOS→MSS_MSA transfer for only that 0x3000 range;
- write only RMB `PMI_CODE_LENGTH=0`, `PMI_META_DATA=0x94600000` and
  `CMD_META_DATA_READY=1`;
- poll RMB status for at most 10 s, accepting only `0x3` and stopping on a
  negative value or timeout;
- attempt exactly one MSS_MSA→HLOS return of the same range and report
  `ok=1` only when status is 3 and the return rc is 0.

From the STOP_CORE clear onward the path reads only RMB; it never falls back
to Q6 reads. It adds no SCM operation type, does not share the 112 MiB modem
range, does not load MODEM.Bxx or start the full baseband, and does not touch
Data or OTG.

### Offline validation and packed artifact

The A4 implementation is committed as `4b98bbd3` and the digest-initializer
fix as `6ddda5c3` (`6ddda5c3e6e1dc7d50d9675417153771457d21de`). Mac built the
audited 200908 profile with `-Werror` object audit passing and all four host
core tests passing; Windows and Mac each report 110/110 Cheeseburger Python
tests (Mac's 6 external-sample skips are intentional). The full compile log
still records the two pre-existing warnings (`CheeseburgerHaptics.h:57` shadow
and the existing `readyUs/stepMs` narrowing); neither is in the new profile
or authentication code. The profile-validation report records all pinned
digests, `b00_b01_equals_mdt=true`, 30 PH / 28 loadable / 25 files and all
layout totals.

The packed image is outside Git at
`E:\WindowsData\Project\ios16\img\ab-runs\a4-auth-200908-6ddda5c3-20261227-1929\cheeseburger-6ddda5c3-20g81-a4-auth-200908.img`
(also mirrored from Mac `/Users/lss/ios16/ab-runs/a4-auth-200908-6ddda5c3-20261227-1929/`):
81,383,424 B, SHA-256
`55b7cd323e0dfb344af44313bda792ac23bc7ed90cc8becdf0a655b91241a354`.
Payload is `677220d9...55a89e`; payload-kernel is
`689052a1...97b76b22`; pre-pack kernel is `9d533326...e502591`; ADT is
`3e41f6ec...92f3039`; trust cache is `b49eef61...ba87290` and GPU addon is
`f67fd641...f1a6a`. The archive is `16f0653c...edcf755b`.

The command line is 994 B + NUL = 995/1024 bytes, with `cufsroot=1`,
`offline-scaler-cpu=1`, `w1=35`, and no `cufsmodem=1`,
`cufsmodemverify=1` or `w1=34`. ADT `/chosen/unixnu-log` is verified as
`debug=1`, `sinks=2`, `serial=1`. `verify.json` reports payload/kernel/ADT
matches, trust-cache mapping and DarwinBoot cache validity all true. The
image's embedded scan finds 200908 MBA/MDT once each at `0x3b050` and
`0x732f8`, with both legacy 201203 blobs absent; the legacy AL scan finds the
inverse and is archived beside it as `legacy-al-embedded-scan.json`.

### A4 single-boot result (w1=35, COM11)

On 2026-12-27, after the explicit user instruction, one temporary
`fastboot -s 16149951 boot` of the A4 image returned `rc=0` in 12.164 s
(12.186 s wall time); there was no flash, erase, write, reset or Data/OTG
change. The device enumerated as Apple USB `COM11`, and a 300 s capture
recorded 6,811 UXNL1 frames / 5,661,215 payload bytes. The complete `CB-AN`
sequence was:

```text
CB-AN n=4 auth profile=200908 mba-bytes=230056 mdt-bytes=8412 mba-sha256=1 mdt-sha256=1 layout=1 ph=30 load=28 files=25 sum-filesz=56674141 sum-memsz=116483561 span=8d000000..94000000
CB-AN n=4 ready us=72595 pbl=1 mba=2
CB-AN n=4 mdt bytes=8412 magic=464c457f ph=52/32/30 entry=8d000000 ok=1
CB-AN n=4 layout mdt=94600000/3000 align=1 inpool=1 mba-ov=0 args=180c3f000 args-ov=0 low32=1 ok=1
CB-AN n=4 copy bytes=8412 ok=1
CB-AN n=4 scm mss=0 size=3000
CB-AN n=4 start meta=94600000 len=0 cmd=1
CB-AN n=4 status us=36 raw=2(2)
CB-AN n=4 status us=5038 raw=3(3)
CB-AN n=4 done us=6734 pbl=1 mba=3(3) chg=1 timeout=0 mss=0 hlos=0 ok=1
```

The final line satisfies the acceptance gate: same-version 200908 MBA/MDT
digests and layout passed, metadata copy and HLOS→MSS transfer succeeded,
RMB reached `0x3`, the 0x3000 range was returned with both SCM return codes 0,
and the final status was `mba=3(3) timeout=0 mss=0 hlos=0 ok=1`. This is the
same-version 200908 hardware evidence that the old 201203 AL run could not
provide. After the helper returned, `CB-WG` and `CB-W1` continued normally;
`IO80211Controller service=0` and `AppleBCMWLANCore service=0` remain expected
because A4 stops after metadata authentication and does not load the full
modem or share the 112 MiB range. No `CB-AM`, rejection, layout/copy failure
or stop condition occurred.

Stability over the 300 s capture: heartbeat IDs 2..4728 (4,727 unique, no
gaps), every heartbeat `stage=18 err=0`; last state `cpu=on=8`, `ui=stg=11`,
`live=1/1/1080x1920`; both SHNGROOT windows were published; `Data store
mode=2`; zero panic, 900E, UFS timeout/reset or verifier error. No retry was
performed and the device remained running after the capture.

Evidence is under
`E:\WindowsData\Project\ios16\img\ab-runs\a4-auth-200908-6ddda5c3-20261227-1929\on-device-20261227-195722\`:
`com.txt` SHA-256 `5b0252ac0dc1b8fc58265d30e8667e725bdc06722dab98e1fe0f742879f9429a`,
`summary.json` `db0b49f704a07d945a3bdfa6ae422ee7324b07fb4e5a80fbb39ab7d3a05ea943`,
`key-lines.txt` `25d55910bc51ff433a888065f3cef986b9f82f2e74dcbf099cc789ec1cf48a6d`,
`fastboot-boot.txt` `fb8f710cc5139ecd05e471e26c8693533651e12a4a33f4b95b1bef9ddb6d8727`
and `fault-scan.txt` `d3ff95f65484215befbe4729e17c6ce5a1bbf873768ee29898287529221d6821`.
The summary reports 6,811 frames, 4,727 heartbeats, zero missing, zero faults
and `a4.ok=true`.

## A5 — read-only 200908 load-plan preflight (w1=36)

`w1=36` is a separate, default-off, read-only diagnostic. It reuses the
audited 200908 MBA/MDT profile and `CheeseburgerModemManifest.h`, but never
starts clocks, maps the 112 MiB target, issues SCM, writes DeviceTree
properties, loads `MODEM.Bxx` or starts Q6. It runs before the old W1 sample
loop and logs only `CB-MP` lines.

### Runtime evidence and validation

The preflight reads the live boot handoff instead of relying on constants:

- `PE_state.bootArgs` supplies the XNU physical base, window size, actual
  usable size, `topOfKernelData`, video range and DeviceTree length;
  `ml_static_vtop()` resolves the live ADT and boot-args physical ranges.
- `vm_first_phys`/`vm_last_phys` must equal the XNU boot window, and the
  target `[0x8d000000,0x94000000)` must be outside that window and outside
  `topOfKernelData`.
- `/chosen/dram-base` and `/chosen/dram-size` must contain the target.
- `/chosen/darwinboot-memory-excluded` and the new
  `/chosen/darwinboot-memory-outside` table are read at runtime. Both are
  64-slot tables; the latter is enabled by `owned_memory_outside_ranges = 64`
  in `devices/cheeseburger/board.toml`. The outside table must be present,
  non-empty and not full, so its absence of the target is a complete free-run
  result rather than a truncated table. Every nonzero entry is checked for
  page alignment, ordering, bounds and target overlap.
- `/chosen/memory-map` supplies the live `PackedRAMDisk`, `TrustCache` and
  `GpuAddon` ranges; all must be present and must not overlap the target.
  The ADT, boot-args, video and XNU payload ranges are also checked.
- `pmap_valid_page()` and `pmap_page_is_excluded()` are evaluated for all
  28,672 target pages; any `pmap_valid_page` hit is a hard stop.
- The fixed PVT1 `/reserved-memory` map is audited from the packed appended DTB
  by `cheeseburger_mss_plan_audit.py` and encoded as `kBoardReserved` in
  `CheeseburgerMssPlanCore.h`: the 112 MiB target must be exactly
  `modem_region`, and no other audited fixed reservation may intersect it.

`compileLoadPlan()` checks all 30 program headers (PH0/PH1 ELF metadata plus
28 loadable PH2..PH29), maps the 25 file-bearing segments to the exact
`CheeseburgerModemManifest.h` names/sizes/mem sizes, identifies zero-only
segments 15/19/29, and proves alignment, bounds, overflow, non-overlap, gap
totals, per-segment tail zero-fill and the 112 MiB identity. The required
identity is `file_bytes + tail_zero + gaps = 117,440,512`; for 200908 the
values are 56,674,141 + 59,809,420 + 956,951.

### Built image and offline evidence

The image was built from commit
`56b62f3b5563a7a0d166b40ee3459714d68d29cd` with the audited 200908 MBA/MDT
and B00/B01 inputs, the preserved 40G Data seed (`--skip-setup`, post-skip
SHA-256 `8cd37800e1dd6378918dfe0cfe399af9cb802c96209a6e9e8691a30096ad06e0`),
owner trust cache `b49eef61…ba87290`, GPU addon `f67fd641…f1a6a` and
`--unique-chip-id 0123456789abcdef`. `logging` was temporarily set to
`debug=true/serial=true` for the payload, exactly as in A4, then restored;
the committed board file still has debug/serial false.

The packed image is
`E:\WindowsData\Project\ios16\img\ab-runs\a5-mss-plan-56b62f3b-20261227-210831\cheeseburger-56b62f3b-20g81-a5-mss-plan.img`
(also at `/Users/lss/ios16/ab-runs/a5-mss-plan-56b62f3b-20261227-210831/`):
81,383,424 B, SHA-256
`f69402f0ced2f6412857fdd4b1be7ddab6987f4ea52ecd5431fcafb50bd6b30a`.
Payload is `c4ec56cfbd5e2b57016c128759c435578418b17895c5babc5065c815ddc3482a`;
payload-kernel is `fc15708aae2f691bb26d12c71d871e2040ca2f57af09cff06350ae6751b56804`;
pre-pack kernel is `00484ecfff593f7338d19eb4d96bc6350e04f3f4b841b0ea07a9b382af0e633d`;
ADT is `7898bd2227c8d2f4e604e1ef64152c44d47e64987b305e8a66c9f770b7dfbac8`;
the archive is `910adaeb1475833f999e62bb7e418cda29aeee4b5f5fab3b37980eaa7459fa5c`.
The command line is 994 B + NUL = 995/1024 bytes with `cufsroot=1`,
`offline-scaler-cpu=1`, `w1=36`, and no `cufsmodem=1`,
`cufsmodemverify=1` or `w1=35`.

The ADT template has `/chosen/unixnu-log` `debug=1/sinks=2/serial=1`, 64-slot
excluded and outside placeholders, and all three live memory-map
placeholders; `verify.json` reports payload/kernel/ADT/trust matches, trust
mapping and DarwinBoot cache validity all true. `plan-audit.json`
(`ok=true`, SHA-256
`2ba4cad050efef77174e49add9a746d5a912514610087edfc6d4d2620eec5376`)
validated the packed image's appended DTB (`modem_region` exactly
`0x8d000000/0x7000000`, no other reserved overlap), the 30/28/25/3/2
program-header summary and all 25 manifest file mappings. The embedded scan
finds the 200908 MBA/MDT once each and both legacy 201203 blobs zero times.
Windows and Mac archived 26 files have identical SHA-256 values. Windows and
Mac Cheeseburger Python tests are each 114/114 (Mac's 6 external-sample skip
is intentional); Mac `unixnu build kernel` passed all five host core tests,
including `cheeseburger_mss_plan_core_test`, with the component `-Werror`
object audit passing. The two pre-existing compile warnings remain as
documented for A4.

### A5 single-boot result (w1=36, COM11)

On 2026-12-27, after the explicit user hardware-test instruction, one temporary
`fastboot -s 16149951 boot` of the A5 image returned `rc=0` in 12.218 s.
No flash, erase, reset, target write, SCM request or Q6 start was performed;
OTG remained off and Data was not modified.

The Apple USB `COM11` capture recorded 6,966 UXNL1 frames and 5,676,243
payload bytes. The reconstructed `CB-MP` sequence contained all 36 expected
lines (start, source, plan, boot, live, 30 program headers and done), with all
30 program headers `ok=1` and the final acceptance line:

```text
CB-MP n=1 start profile=200908 target=8d000000/7000000
CB-MP n=1 source profile=200908 mba-sha256=1 mdt-sha256=1 layout=1
CB-MP n=1 plan ph=30 load=28 files=25 zero=3 meta=2 file-bytes=56674141 mem-bytes=116483561 tail-zero=59809420 gaps=956951 span=117440512
CB-MP n=1 boot dram=80000000/1fccc0000 xnu=180004000/100000000 vm=180004000/280004000 usable=fccbc000 top=184eb0000 adt=184cbd000/4bac video=9d400000/7e9000 bootargs=1801b0858/480
CB-MP n=1 live excluded=1/64 outside=8/64 payload=3 pmap-valid=0/28672 pmap-excluded=0
CB-MP n=1 done ok=1 reason=ok ph=30 load=28 files=25 zero=3 meta=2 file-bytes=56674141 mem-bytes=116483561 tail-zero=59809420 gaps=956951 span=117440512 payloads=3 outside=8 excluded=1 pmap-valid=0/28672
```

The live-memory result proves the 200908 load plan fits the audited 112 MiB
`modem_region` without intersecting the XNU boot window, `topOfKernelData`,
ADT, boot-args, video, live payload ranges or the 64-slot excluded/outside
tables. None of the 28,672 target pages was reported as a valid pmap page.

Stability over the capture was clean: 4,709 heartbeats, IDs 2..4710 with no
gaps, every sample `stage=18 err=0`; the final heartbeat was `HB=4710` at
`t=4901018153` with `cpu=on=8`, `ui=stg=11` and
`live=1/1/1080x1920`. Both SHNGROOT windows were published, Data remained
`mode=2 lba=19015354 blocks=10486081 bytes=42950987776`, and the fault scan
found no panic, kernel trap, Data abort, undefined instruction, 900E, UFS
timeout/reset or `CB-MP done ok=0`.

Raw serial frames interleaved `tx=<n>` heartbeat fragments into the long
boot, PH12 and PH25 lines. The raw capture is preserved unchanged; analysis
must remove complete `tx=<n>` lines before joining fragments. In particular,
the split `xnu=180` + `004000/100000000` reconstructs to
`xnu=180004000/100000000`. The derived `key-lines.txt` and `summary.json`
use the corrected reconstruction.

Evidence is under
`E:\WindowsData\Project\ios16\img\ab-runs\a5-mss-plan-56b62f3b-20261227-210831\on-device-20261227-212736\`:
`com.txt` SHA-256
`f828b25e1f9f781d6dce82b375a0eff6881cd6a953a804aae602a418a2425fae`;
`com.raw` `8b59760e5e8bac7a1f367adde095e7a2942be2f10687cb428a446c8bb9ebb73a`;
`com.txt.jsonl` `327f7b3f8a4e25fc896be131e0f1e91d6d962f4b3e2a51c4cc0d6fe276195cd4`;
`summary.json` `4aa0c47abd6cbe6906a48a7adb82949911e83a54d5677ffac644d014952abb25`;
`key-lines.txt` `2bf083df4a72c9ffd4610bd381850d2e8fc80554ec2a6e5c01be0b30c37998b5`;
`fastboot-boot.txt` `730766e996bec0550de386ea8e56bf41caeecad2da6b1d329e313bdbcd885d36`;
and `fault-scan.txt` `d3ff95f65484215befbe4729e17c6ce5a1bbf873768ee29898287529221d6821`.

**Status: A5 read-only load-plan preflight passed on hardware.** The
predeclared stop conditions were all clear, and this mode never wrote or
shared the 112 MiB target, issued SCM, loaded `MODEM.Bxx` or started Q6.
Any subsequent sharing or full-segment loading requires a separate reviewed
stage; it is not authorized or implemented by this result.

## A6 — bounded ordinary-buffer load rehearsal and ownership audit (offline; not booted)

### Ownership conclusion: unknown

The current evidence does not establish that HLOS owns the complete
`[0x8d000000, 0x94000000)` 112 MiB range on this boot. The audit records each
piece without overstating it:

- the audited PVT1 DTB reserves the range as `modem_region`; reservation is not
  XPU/SCM ownership;
- A5 proved `pmap-valid=0/28672`, which only says XNU has no valid pmap mapping
  in the window;
- A4 transferred and authenticated the 0x3000-byte MDT staging range at
  `0x94600000`, not the 112 MiB modem range;
- no runtime full-range ownership query or SCM result, no bootloader/TZ handoff
  record, and no executed vendor `pil_boot()` transition were observed;
- the vendor cold-boot comment in `pil-msa.c` and its
  `pil_assign_mem_to_subsys_and_linux()`/`pil_reclaim_mem()` sequence describe
  the expected vendor path, not the state reached by this custom XNU boot.

`ShareReclaimFlow::init()` therefore retains its explicit
`confirmedOwnership == HlosOnly` gate and rejects the range before emitting a
request. A6 does not change that gate and performs no SCM call, no target mapping
or write, and no Q6 start. The detailed report is
`ownership-audit.json` (SHA-256
`fb8a961f18326c2f2e03ec763532ceb7d39046e5f2949cef53577e4c1ac61c07`).

### Bounded rehearsal implementation

`drivers/CheeseburgerInput/CheeseburgerMssRehearsalCore.h` is a pure,
host-tested state machine that reuses the A5 `LoadPlan` and manifest. It uses
one ordinary buffer sized for the largest segment:

- `kWindowBytes = 31,154,176` (largest manifest `memsz`, not 112 MiB);
- `kGuardBytes = 64` with `kAllocationBytes = 31,154,240`;
- `kModemRehearsePeakBufferBytes = 31,236,160` including the A3 FAT/root
  buffers and MDT/B00+B01 capture buffers.

The core validates the 28 loadable segments, 25 file segments, three zero-only
segments, target offsets, non-overlap, gap totals, per-segment tail zero-fill,
the guard bytes, and the totals
`56,674,141 + 59,809,420 + 956,951 = 117,440,512`. A gap is advanced
logically and is never passed to a write; a source short/long read, digest
mismatch, tail/zero corruption, overlap, gap mismatch or window overrun returns
the first specific error.

The UFS diagnostic is default-off via `cufsmodemrehearse=1` (it also requires
`cufsroot=1` and `cufsmodem=1`, and is mutually exclusive with the selected
A3/A3-invent diagnostics). It reuses `readModemVerifyBlocks()` and the A3
read budgets (4096 reads / 16384 blocks), verifies the exact 200908
MBA/MDT/B00/B01 bundle and `B00+B01 == MDT`, compiles the A5 plan from the
on-disk MDT, and runs the rehearsal on the LUN 4 `IMAGE` files. It never maps
`0x8d000000` or calls SCM/Q6. It logs one `CUFSMODRHY seg=...` line per segment
with target offset, `filesz/memsz`, tail, gap, source SHA-256 and
`hash=1 dst=1 zero=1`; failure records `failed-ph`, `name`, `reason` and
`cleanup=1`, with the same cleanup result published as
`ufs-modem-rehearse-cleanup-ok`.

Expected success line (exact summary fields):

```text
CheeseburgerUfs: CUFSMODRHY done ok=1 stage=0 segs=28 files=25 zero=3 file-bytes=56674141 mem-bytes=116483561 tail-zero=59809420 gaps=956951 span=117440512 peak=31236160 window=31154176 ... cleanup=1
```

`scripts/cheeseburger_mss_rehearsal_audit.py` independently replays the actual
200908 rescue `NON-HLOS.bin` FAT: it validates the 200908 profile, regenerates
the fixed header comparison, runs the A5 plan, and replays all 28 segments in a
single 31,154,176-byte ordinary bytearray. `rehearsal-audit.json` reports
`ok=true`, 28/25/3 segments, 56,674,141 file bytes, 116,483,561 memory bytes,
59,809,420 tail-zero bytes, 956,951 gap bytes and 117,440,512 span bytes
(SHA-256 `911759fd2a9da970128e4dfb9debd389b57f4eb2961b87da976238202af2debf`).

### Build, tests and image read-back

The implementation commit is `0f703fd7`; `unixnu build kernel` passed the
Mac `-Werror` component object audits, all host core tests (including
`cheeseburger_mss_rehearsal_core_test`), and the full kernel/prelink. Windows
and Mac Cheeseburger tests are both **125/125** (Mac skips the same 8
external-sample tests).

The packed image is
`E:\WindowsData\Project\ios16\img\ab-runs\a6-mss-rehearsal-0f703fd7-20261227-2233\cheeseburger-0f703fd7-20g81-a6-mss-rehearsal.img`
(also `/Users/lss/ios16/ab-runs/a6-mss-rehearsal-0f703fd7-20261227-2233/`):
81,383,424 B, SHA-256
`200a730a7a9255bcf9319f26b7d4e67add39c8e5d7688b4f67c5d397ffa51765`.
Payload is `ea288a19bc91885ba825a9a36b406c8dd6b5a8e2fb215d377ed202173a2f9f35`; payload-kernel is `c8d635f1db99ac8c0dde005799c0d9695e715c1f1d4abb1a661046308d456edf`;
prepack kernel is `0366c1516ac9a2f06733d2d8ecd7c312c7e7bec8494e51da226b2fdba6164fee`;
ADT is `01a1c8362f2e2720248ac12c28ca80b86024d05a829e95a99d3afe971fc9c7ac`.
The command line is 1020 B + NUL = 1021/1024 with
`cufsroot=1 offline-scaler-cpu=1 cufsmodem=1 cufsmodemrehearse=1`, with no
`w1=`, `cufsmodemverify` or `cufsmodeminspect`. The ADT has serial/debug sinks
enabled, and `verify.json` reports payload/kernel/ADT/trust matches, trust-cache
validity and ADT trust-cache mapping all true. `plan-audit.json` is `ok=true`
(SHA-256 `0b9d7464284fad750fdf36be786a78b701c7000e078b6d5a9e3ff782d2f952e9`)
and the embedded scan finds 200908 MBA/MDT once each and legacy 201203 blobs
zero times. The reused owner trust cache is `b49eef61...ba87290`, GPU addon is
`f67fd641...f1a6a`, and the preserved 40G Data seed is `8cd37800...ad06e0`.

### Next hardware acceptance and stop conditions

**Status: the original A6 image (`200a730a...a51765`) was booted once on
2026-12-27 and failed in the rehearsal at stage 7 because of a test-side
B00/B01 comparison bug. It is superseded by A6b below and must not be reused.
The device was left running; no automatic retry or reset was performed.**

The single hardware acceptance run should capture COM for at least 300 s and
require the complete `CUFSMODRHY` start/plan/28-segment/done sequence with
`ok=1 stage=0 segs=28 files=25 zero=3` and the exact totals above, plus stable
heartbeat, UI/Data publication and no panic, 900E or UFS timeout/reset. Stop
without retry on any `done ok=0`, missing/truncated line, name/size/hash/tail/gap
error, unexpected `cleanup=0`, ownership-related discovery, or subsystem fault.
A5 remains the rollback image. This result does not authorize the full 112 MiB
share, actual target segment writes, final modem authentication or Q6 boot; those
remain a separately reviewed stage.

### A6 first hardware result and A6b correction (not booted)

The single authorized A6 boot returned fastboot `rc=0` in 12.217 s. The COM
capture recorded 5,403 UXNL1 frames / 5,280,918 payload bytes (two reported USB
frame gaps, none affecting heartbeat continuity). The complete A6 result was:

```text
t=79196976 CheeseburgerUfs: CUFSMODRHY start profile=200908 targets=29 segs=28 files=25 zero=3 peak=31236160 window=31154176 max-reads=4096 max-blocks=16384 ordinary=1
t=79272541 CheeseburgerUfs: CUFSMODRHY done ok=0 stage=7 segs=0 files=0 zero=0 file-bytes=0 mem-bytes=0 tail-zero=0 gaps=0 span=0 peak=31236160 window=31154176 reads=22 blocks=89 us=75448 failed-ph=0 name=none reason=b00b01-mismatch cleanup=1
```

No plan, segment or target access followed (`segs=0`; no SCM/Q6 path was
reached). The first failure was a local comparison bug: the driver compared
the concatenated B00+B01 buffer with a shifted copy of itself before comparing
it with the MDT. Firmware digests and the offline B00+B01 reconstruction were
correct. Commit `781fcf83` removes the invalid comparison and keeps the exact
checks `b00Size + b01Size == mdtSize` and
`memcmp(b00b01Buffer, mdtBuffer, mdtSize) == 0`; `ac0919bf` tightens the
regression. The device remained stable for the full capture: 4,866 heartbeats,
IDs 2..4867 with no gaps, every `stage=18 err=0`; SHNGROOT and Data remained
published; zero panic/900E/UFS-reset faults. Evidence is under
`E:\WindowsData\Project\ios16\img\ab-runs\a6-mss-rehearsal-0f703fd7-20261227-2233\on-device-20261227-225150\`;
`summary.json` SHA-256
`13632792dae1d3f760d4f6ebbe6664706c948ddee75f69e249e5759dd8af2c7` and
`fault-scan.txt` `f754730e83369d0dda414d4db6780985e7e44c1b5b48042e278f556da8581b00`.

The corrected **A6b** image was rebuilt from commit `ac0919bf` and packaged
outside the device at
`E:\WindowsData\Project\ios16\img\ab-runs\a6b-mss-rehearsal-ac0919bf-20261227-2301\cheeseburger-ac0919bf-20g81-a6b-mss-rehearsal.img`
(also `/Users/lss/ios16/ab-runs/a6b-mss-rehearsal-ac0919bf-20261227-2301/`):
81,383,424 B, SHA-256
`88bedd934167b3ecdd4f02082dbc49d2c8fefae6f7ff8bb140632cd5d9427b3e`.
Payload is `115a154b45dfd279b8ddcbfb293e6201631332b8b1914ad2c6c7838f19a0de67`;
payload-kernel is `3ef1ef590c418467aaa7fb45e496bb5676361a79da5a660af89df9793c690a38`;
prepack kernel is `d273053366e511ef1e44004ce5ab6b3d610c91d67bbde2a089315f4c3ea52abc`;
ADT is `12cf707e1e50faee2db828ab6df53e173fad911ff2e524f70efe5909a97f8606`.
The command line remains 1020 B + NUL = 1021/1024 with
`cufsroot=1 offline-scaler-cpu=1 cufsmodem=1 cufsmodemrehearse=1`.
`verify.json` reports all payload/kernel/ADT/trust matches plus valid trust
cache and ADT mapping; `plan-audit.json` is `ok=true` (SHA-256
`06ecf9373164d547007bd265b712f499d4e57f803aa04ddff05055feab661bc0`), and
the embedded scan has 200908 MBA/MDT once each and 201203 zero times. Both Mac
and Windows archived directories have identical 29-file hash sets.

**Status: A6b was booted once on 2026-12-27 and passed the functional
rehearsal (`done ok=1 stage=0`, 28/25/3, all totals exact). One evidence caveat
remains: the console truncates long lines at 252 characters, so the terminal
`reason=ok cleanup=1` suffix and the final `ok=1` suffix on 11 long segment lines
were not printed. All 28 per-segment records still contained their offset,
sizes, tail/gap, SHA-256 and hash/dst/zero results, and matched the offline
reference. The successful path deterministically frees all five allocated
buffers. This is a logging fix, not a rehearsal failure. No retry was made.**

### A6b hardware result (functional pass; COM log truncation caveat)

A single temporary `fastboot -s 16149951 boot` of the corrected A6b image
returned `rc=0` in 12.232 s. No flash, erase, reset, SCM, target mapping/write
or Q6 start was performed, and no retry was made. The 300-second COM capture
recorded 6,993 UXNL1 frames / 5,613,497 payload bytes. The capture driver
reported two USB frame gaps (409 dropped frames, non-heartbeat), but the
heartbeat sequence remained complete.

The rehearsal emitted all 28 segment records and reached:

```text
CUFSMODRHY done ok=1 stage=0 segs=28 files=25 zero=3 file-bytes=56674141 mem-bytes=116483561 tail-zero=59809420 gaps=956951 span=117440512 peak=31236160 window=31154176 reads=3496 blocks=13985 us=1813203 failed-ph=0 name=no...
```

The line is clipped by the 252-character serial line cap after `name=no`;
`cleanup=1` and `reason=ok` are therefore not visible in COM. All 28 segment
lines were parsed and compared to the offline 200908 reference: every file
name, target offset, filesize, memsize, tail, gap and SHA-256 matched. The 14
longest `CUFSMODRHY` lines (including `done`) are exactly 252 characters because
of the console cap. This does not indicate a rehearsal error: `ok=1`, `stage=0`,
`failed-ph=0` and all expected totals were emitted, and the code frees all five
successfully allocated buffers on this path before logging `cleanup`.

Stability over 300 seconds: 4,711 heartbeats, IDs 2..4712 with no gaps, every
`stage=18 err=0`; both SHNGROOT windows and Data `mode=2 lba=19015354
blocks=10486081 bytes=42950987776` remained published. The final heartbeat was
`HB=4712 t=891249989` with `cpu=on=8`, `ui=stg=11`, `live=1/1/1080x1920`, and
the fault scan found no panic, kernel trap, Data abort, undefined instruction,
900E or UFS timeout/reset.

Evidence is under
`E:\WindowsData\Project\ios16\img\ab-runs\a6b-mss-rehearsal-ac0919bf-20261227-2301\on-device-20261227-231136\`:
`com.txt` SHA-256 `dc45e0619a28e8ca560cc1d65d30064b5979085b6dbe73ab08d6cca5ca242b6f`;
`summary.json` `516b1ec3af841bee6ed543e8271609bb3dc44cc4304cf5b0b63e8503dc4bc578`;
`segment-check.json` `c933505ddd2d22405ffddb4105c4668ca2e469597dd3904b398ca1fcc9974208`;
`key-lines.txt` `ad928342590e13bb6f57f608e903f7b221a2dda9dfe0103fe7bdf7563e088c42`;
`fault-scan.txt` `6ecb80dfa95ff16b8903188f97cf0b1518ef6804c09cf4c61e80372cc66343a7`;
and `fastboot-boot.txt` `00584ef9ee0679806a41d736527f2f0dac38a2519caa36bc9559e863a8987979`.

The next safe action is an offline logging-only shortening so future COM
captures include the full suffix, followed by a separately approved test if
needed. The A6b result remains limited to the ordinary-buffer rehearsal; it
does not authorize the 112 MiB share, real segment writes, final modem
authentication or Q6 boot. The ownership conclusion remains `unknown`.

## A6c — short CUFSMODRHY records and log evidence reconciliation

A6c addresses the 252-character console clipping observed in A6b without
changing global COM, boot arguments, the A3 read budget or the bounded-memory
rehearsal. `NativeCheeseburgerUfs.cpp` now emits each segment as two lines:

- a metadata line: `seg/ph`, `copy|zero`, filename, offset, sizes, tail, gap,
  and trailing `ok=1`;
- a digest line keyed by the same `seg/ph`: full `sha256`, `hash=1`, `dst=1`,
  `zero=1`, clusters, time and `ok=1`.

The final records put `ok`, `stage`, `reason` and `cleanup` first:

```text
CheeseburgerUfs: CUFSMODRHY done ok=%u stage=%u reason=%s cleanup=%u segs=%u files=%u zero=%u failed-ph=%u name=%s
CheeseburgerUfs: CUFSMODRHY bytes file=%llu mem=%llu tail=%llu gaps=%llu span=%llu
CheeseburgerUfs: CUFSMODRHY res peak=%u win=%u reads=%u blocks=%llu us=%llu
```

The worst-case calculation includes `CheeseburgerUfs: `, a 20-digit `t=`
timestamp, 64 hexadecimal digest bytes and all maximum-width numeric fields.
The repository test bounds the worst-case line at **220 characters**, leaving
at least **32 characters** below the measured 252-character cap.

`scripts/cheeseburger_mss_rehearsal_log_audit.py` parses the reconstructed
JSONL stream and distinguishes four cases rather than collapsing them:

- `observed_pass`: 28 correlated `seg/ph` pairs, complete `done ok=1 reason=ok
  cleanup=1`, complete bytes/resources and no truncation;
- `incomplete_log_truncated`: a line reaches the 252-character cap;
- `incomplete_log_missing_lines`: a complete-looking capture lost a meta or
  digest line; the missing `seg/ph` is named;
- `failed`: an observed `done ok=0` with its explicit reason and cleanup.

Dropped capture frames are reported separately and never turned into an
inferred rehearsal failure. The auditor never promotes an unobserved field
from successful code path into observed evidence. The offline replay in
`log-format-replay.json` covers the 28 real 200908 segments, a single lost
digest line (seg 8), a single truncated line (seg 8), a `done ok=0` failure,
and capture-only drops; the expected statuses are exactly the four categories
above. SHA-256 of `log-format-replay.json` is
`eb9d3d570995d149592740d6c052f74e266ebc495426dff1c3532c61fa31c7a2`.

## A7 — explicit ownership evidence and boot-mode audit (offline)

`CheeseburgerMssLoadCore.h` now has one `validateOwnershipEvidence()` gate used
by both `MssLoadFlow::init()` and `ShareReclaimFlow::init()`. Evidence carries
the exact modem/MBA/MDT ranges, owners, covered components, source bits, conflict
count, boot-session ID, observation tick and max age. Both flows reject before
emitting any action on:

- missing runtime source;
- partial component coverage or range mismatch;
- ownership conflict;
- stale or future observation;
- evidence from a different boot session;
- an owner mismatch against the explicit expected baseline.

`MssLoadFlow` no longer derives three owners from valid ranges. Its positive and
negative host tests cover the accepted complete baseline and every rejection
category; `ShareReclaimFlow` uses the same gate with the modem-only requirement.
The current workspace has no accepted runtime source, so the audit remains
`unknown`, `share_reclaim_allowed=false`, `load_flow_ready=false`, with
classification error `missing-source`.

`scripts/cheeseburger_mss_ownership_audit.py` now reads the observed A6b boot
mode and computes classification instead of calling a fixed `classify(false,
false)`. The boot-mode comparison is:

- **Cold boot:** vendor `peripheral-loader.c` `pil_boot()` sources the full
  region from HLOS into HLOS+MSS and later reclaims it to MSS; `pil-msa.c`
  assumes Linux already owns the region after cold boot. This is a vendor
  assumption/path, not evidence that UniXNU executed it.
- **Fastboot temporary boot:** the observed A6b boot used `fastboot ... boot`;
  no vendor PIL full-range transition, SCM ownership query or handoff trace was
  observed. DTB reservation, pmap absence and A4's `0x94600000/0x3000` metadata
  transfer do not prove ownership of the 112 MiB range.
- **SSR:** `pil-msa.c` has a `pil->modem_ssr` branch that returns `phy_addr/
  phy_sz` to Linux before metadata assignment; no SSR occurred and no SSR
  ownership trace exists for this boot.

The audit therefore lists the exact missing evidence: a same-boot full-range
source, accepted source class (`boot_handoff`, `scm_query` or `runtime_scm`),
boot-session ID, observation time/freshness, full component coverage, conflict
state and owner values. It marks `static_audit_exhausted=true` and
`do_not_rerun_until` new same-boot runtime or bootloader/TZ evidence is
available. Do not repeat the static audit or send a share request with an
unknown owner.

### A7 boot-artifact follow-up (offline)

The matching boot-chain artifacts were subsequently extracted from the same
OEM `cheeseburger_23_O.01_200908_repack.zip` rescue package for offline audit.
The inner OPS is 4,187,317,760 B, SHA-256
`5450df4dc1540a627b72f83cdf981aa593eebf7cc45d685d131fde320445d487`;
its extracted `settings.xml` is SHA-256
`45813225637db6a86e37933552ea6f6ce3c3c3a4a5443a6bff5d008f5e85b94c`.
`cheeseburger_boot_handoff_audit.py` reads only the named OPS ranges and
verifies each expected 4 KiB-padded digest. All selected artifacts matched:
XBL `xbl.elf` file SHA-256
`3b36049b0bc932de763c29d12d92816eef974c4e14fbb9fb17c347355434c630`
(padded `ab913e29c4b554fa8bd65f379a9a818f776edca5c46603de27ac8cf42305288f`,
version `BOOT.XF.1.2.2.c1-00034-M8998LZB-2`); TZ `tz.mbn`
`66fdf707d973621c6710b9e6b7e579dbfca4e8f966c4cc334ceff4f92c827335`
(`TZ.BF.4.0.6-00157`); HYP `hyp.mbn`
`2d5705b96c76e928f830796497f346a4a1605b6384d03b5b1cf256fff242f936`;
ABL `abl.elf`
`e11c6578d631b7381d72e5957a1e1a531c39001647f26a7ac32b01cf5aaa7063`.

The XBL `AddMem` configuration names `Kernel` at
`0x80000000+0x05800000`, `SMEM` at `0x86000000+0x00200000`, and a `DXE Heap`
starting at `0x94000000`; `TzAppsRegnAddr=0x86d00000` with size
`0x02200000`. No named XBL entry covers `0x8d000000..0x94000000`; the target
is in the unnamed hole after `SMEM` and immediately below `DXE Heap`. TZ names
the `MSS_MPU` and `MSS_Q6_MPU` XPU blocks, but the static image contains no
full-range owner pair and those block names are not a runtime ownership record.

The matching TZ image's SCM dispatch table contains 90 records, including 11
registered commands for the memory-protection service (`0x0c`): `0x02`
RESTORE_SEC_CFG, `0x03` GET_PTBL_MEM_SIZE, `0x04` PTBL_MEM_INIT, `0x05`
SET_CP_POOL_SIZE, `0x0e` XPU violation-fatal policy, `0x0f` deprecated secure
display control, `0x16` `HYP_MEM_PROTECT_ASSIGN`, `0x17` TAGVM, `0x18`
HYP_SID_PROTECT_ASSIGN, `0x19` ASSIGN_IO_RANGE, and `0x23`
ENABLE_TOGGLE_XPU. None returns the current per-range VMID/owner: `0x03`
only sizes multimedia page-table memory, `0x0e` only configures/reports the
violation-fatal policy, `0x16`/`0x18`/`0x19` mutate ownership or assignment,
and `0x23` toggles XPU state. This matching firmware therefore exposes **no
supported read-only SCM ownership query**.

The same-device prior Android dmesg (serial `16149951`, SHA-256
`e9a1651fef88ce220d297c07c2b674149305ddb79469ba2041511c14396681c1`)
shows `modem_region@8cc00000` at `0x8d000000` size 112 MiB, as a
`removed-dma-pool`, assigned to `4080000.qcom,mss`; `pil-q6v5-mss` reports
`No pas_id found`, and `qcom,mba-mem@0` is assigned the separate MBA region.
That proves Linux's prior-boot memory-management classification only. It does
not provide a same-boot XPU owner, boot-session observation or SCM result, and
the boot artifacts do not flip `confirmedOwnership` to `HlosOnly`.

The boot-chain static audit is fail-closed. It reports `complete` only when the
required XBL/TZ/HYP/ABL artifacts are present, every padded digest matches, the
XBL and TZ versions match the selected `200908` profile, the XBL `AddMem` map is
parsed, and the TZ dispatch table is complete, non-empty and has the exact
expected 11 memory-protection commands (plus the remaining classified
records). Empty, missing, truncated, tampered or version-mismatched input now
produces `static_audit_status=unknown` and does not claim that a per-range
ownership query is absent. On the verified 200908 image, no supported per-range
SCM owner query exists.

The handoff trace also found no producer for the runtime ownership record.
`drivers/DarwinBoot/DarwinBootPkg/Driver/BootArgs.h` carries memory, kernel,
video, DT and command-line fields only; `DarwinBoot.c` builds those boot args
and memory-window metadata; and `NativeCheeseburgerInput.cpp:2617-2746` builds
`MemoryEvidence` from `PE_state.bootArgs`, `/chosen`, `/chosen/memory-map` and
pmap. None produces `OwnershipEvidence`, `bootSessionId`, `observedTick` or
`maxAgeTicks`; those exist only in the host load model and tests. Cold boot,
fastboot temporary boot and SSR are distinct paths, and the current fastboot
boot has not supplied a same-boot bootloader/TZ owner record. Android dmesg,
DT reservations and package artifacts cannot fill that gap.

The Python ownership audit now mirrors the C++ gate for exact modem/MBA/MDT
ranges, alignment, required coverage, overlapping conflicts, boot-session
matching, observation freshness (including future timestamps) and owner
baseline mismatch. `collect()` remains `None` because no real runtime source
is wired; simulated evidence cannot authorize share or reclaim.

### A7 cold-boot/SSR handoff contract comparison (offline)

The local LineageOS 18.1 `9932c9e3` PIL implementation has a real cold-boot
assumption, but no evidence is available that the current fastboot temporary
boot satisfies it. The exact paths are:

- `pil-q6v5-mss.c:218` sets `desc.modem_ssr=false` when the descriptor is
  created. `peripheral-loader.c:1105` sets it true only in `pil_shutdown()`;
  `peripheral-loader.c:1042` clears it back to false only after a complete
  `auth_and_reset` succeeds. The flag is Linux-local state, not a TZ/XPU owner
  record.
- `peripheral-loader.c:970-1039` is the full `pil_boot()` image path:
  `pil_init_mmap` and proxy vote, `init_image`, `mem_setup`, then for
  `subsys_vmid > 0` `pil_assign_mem_to_subsys_and_linux(region)` (HLOS+MSS),
  load every segment, `pil_reclaim_mem(region, subsys_vmid)` (MSS), and finally
  `auth_and_reset`. Only then does it clear `modem_ssr`.
- `pil-msa.c:717-740` is earlier, metadata-only authentication. If
  `subsys_vmid > 0` and `modem_ssr` is true, it first returns the full
  `phy_addr/phy_sz` region to Linux before assigning only the MDT metadata
  buffer to MSS. `pil-msa.c:760-763` always returns that metadata buffer to
  Linux after the authentication wait. On cold boot (`modem_ssr=false`) the
  full-region return is deliberately skipped because the vendor comment
  assumes Linux already owns the region.
- Failure handling is asymmetric. After a full-region handoff, an
  `auth_and_reset` failure enters `peripheral-loader.c:1044-1047` and assigns
  the region back to Linux; later error exits can reclaim shared memory to
  HLOS at `:1062-1067`, and `pil_free_memory()` does the same at `:1117-1124`.
  However `pil_assign_mem_to_linux()` and `pil_reclaim_mem()` themselves panic
  on a failed `hyp_assign_phys()` (`:340-352`, `:374-388`). The vendor error
  path therefore cannot be treated as a guaranteed rollback if the XPU/SCM
  call itself fails.

Comparison with the actual Apple-side experiments:

- A4/AL (`w1MssMbaStart` + `w1MssMdtAuth` in
  `NativeCheeseburgerInput.cpp`) writes MBA at `0x94500000`, assigns the 1 MiB
  MBA/DP window to MSS, starts MBA, copies the 8412 B MDT to `0x94600000`,
  assigns only the `0x3000` metadata transfer window to MSS, waits for
  `MBA_STATUS=3`, and returns that metadata window to HLOS. This matches the
  intermediate state after `pil_msa_auth_modem_mdt` (`pil-msa.c:717-763`):
  MDT metadata is back in HLOS, while MBA/DP remains in MSS. The final vendor
  `pil_msa_mba_auth()` return of MBA/DP to HLOS is at `pil-msa.c:844-853` and
  occurs only after the full segment load and `auth_and_reset`; A4 did not
  perform that final step. Thus the MBA/MDT intermediate state is consistent
  with the vendor sequence, but it is not the full boot state.
- A4 does not execute `pil_assign_mem_to_subsys_and_linux` on the full
  `[0x8d000000,0x94000000)` region, does not load the 28 MODEM segments, does
  not call `pil_reclaim_mem` to hand the region to MSS, and does not run
  `auth_and_reset`. MBA/MDT metadata return success therefore does not prove
  full-region ownership or the later full modem loader state.
- A5 and A6c were separate boots/steps. A6c's ordinary-buffer rehearsal and
  300 s stability prove that bounded offline loading path, not that a prior
  cold-boot contract was present in the A4 boot. Combining A4, A5 and A6c into
  one successful PIL boot would be invalid.

Conclusion: there is **no provable cold-boot or SSR handoff contract for the
current fastboot temporary boot** in the available evidence. The vendor code
documents what a normal Android cold boot and an SSR reload assume, but the
current boot did not execute that full transition and its entry owner is
unknown. Pause this path; do not substitute the Linux flag or assumption for a
same-boot owner record.

The minimum missing external evidence is one same-boot bootloader/TZ (or
validated handoff) record carrying the boot session, boot mode
(cold/fastboot/SSR), and current XPU/VMID ownership of the full 112 MiB modem
range plus the separate MBA/MDT windows, or an independently approved safe
read-only hardware observation. Obtain it from a trusted bootloader/TZ handoff
artifact/log or an approved read-only owner readout; do not infer it from
static packages, Linux `modem_ssr`, DT reservations, or blind XPU probing.

### WLFW IPCRTR/GLINK host replay

`wlfw_ipcrtr_replay.h` decodes one complete IPCRTR v1 frame: a 32-byte
`rr_header_v1` plus one 20-byte `union rr_control_msg`. The 8998 reference
(LineageOS 18.1 `9932c9e3`, `ipc_router_xprt.h`, `ipc_router.h` and
`net/ipc_router/ipc_router_core.c`) supplies `WLFW_SERVICE_ID_V01=0x45`,
version 1, instance 0. Header node/port fields are transport addresses; server
ownership comes only from the NEW_SERVER/REMOVE_SERVER payload. Its tests
cover first appearance, duplicate announcement, port change, server removal,
wrong node/instance/version/service, header/payload mismatch, truncated and
oversized frames, V2 skip, reset and reannouncement.

`wlfw_glink_replay.h` adds the MPSS GLINK SMEM transport layer immediately
below it. The wire command reference is `glink_smem_native_xprt.c:1931-2024`:
`u16 id, u16 lcid, u32 riid, u32 size, u32 size_left`, then `size` payload
bytes and `ALIGN(size, 8)-size` FIFO padding bytes. Receive behavior is at
`:679-770`; `glink.c:5295-5365` notifies the IPC Router only when the RX intent
is complete. The host replayer uses five concurrent reassembly slots and a
2048-byte per-packet bound, matching the five `LO_RX_INTENT_SIZE` intents in
`ipc_router_glink_xprt.c:49-54, 388-407`; this is deliberately not the RPM
256-byte layout. Pure replay accepts any nonzero intent id. Strict mode uses a
separate published `(intent id, capacity)` table (up to ten entries) and rejects
unpublished ids, so the five slots are never mistaken for the five published
intent ids. It rejects oversized or malformed fragments, copies only the payload
(never padding), checks `size_left` sequences and capacity, and calls
`wlfw_observe_ipcrtr_v1` only after `size_left` reaches zero.

`ipc_router_glink_xprt.c:312-350` shows why the layers must not be conflated:
after GLINK completes one packet, `glink_xprt_copy_data()` walks one packet's
iovec/scatter buffers into an `rr_packet`. Those iovec slices are parts of one
complete GLINK packet, not transport fragments and not separate messages. The
host replayer therefore flattens transport fragments first and passes one
contiguous complete packet to the IPCRTR decoder; it never concatenates across
messages and does not treat a raw IPCRTR buffer as a GLINK fragment.

Once the channel and intent are known, a malformed start/continuation (short
header, truncated payload, trailing bytes or capacity overflow) clears only that
intent's partial slot before returning. A later tail for the damaged intent
therefore cannot complete the old message, while other active slots remain
usable. `wlfw_glink_replayer_reset()` increments a host-only ingress generation,
discards all partial slots and published intents, and resets the discovered
peer; it must be called only on observed disconnect/confirmed restart, never on
a timeout. The wire has no generation, sequence number or checksum: a callback
tagged with an old generation is rejected, a continuation after reset is
rejected as no-active, but a complete old frame that arrives without a
trustworthy generation tag is byte-identical to a fresh frame and can be
accepted. The tests cover split points across the 32-byte IPCRTR header,
nonzero padding, wrong channel/intent, duplicate start, stale `size_left`,
bad-tail slot clearing, strict published-intent/capacity binding, truncated or
trailing fragments, overflow, five-slot exhaustion, interleaved intents,
half-packet disconnect, stale-generation rejection, reset/reannouncement, and
invalid IPCRTR frames leaving the peer unchanged.

`wlfw_qmi_register.h` connects the first WLFW v01 QMI transaction in the host.
The flow follows `icnss.c:2136-2188`: a GLINK-reassembled IPCRTR NEW_SERVER for
service `0x45`, version 1, instance 0 is accepted by discovery; the host then
explicitly calls connect and power-on simulation; `wlfw_qmi_register_start()`
encodes the default-quirk IND_REGISTER request (`icnss.c:1395-1456`) with
`client_id=0x4b4e454c` and TLVs `0x10/0x13/0x14/0x15/0x19`, wraps it in an
IPCRTR v1 DATA packet, and records the 16-bit QMI transaction id. A service
response is delivered as fragmented GLINK -> complete IPCRTR DATA -> optional
packet callback -> QMI state. Validation covers ingress generation, source and
destination endpoints, QMI control flag, transaction id, message id `0x0020`,
IPCRTR/QMI/TLV lengths, mandatory result TLV `0x02`, optional fw_status TLV
`0x10`, and result/error values.

Only a matching QMI success response changes the phase to `REGISTERED`.
Timeout is explicit via a logical deadline; late replies, duplicate replies,
wrong-transaction old replies, rejected results, wrong endpoint/message id,
malformed lengths/TLVs, service removal and transport restart are all rejected
in regression. FW_READY is an indication (`0x04`, message `0x0021`) and is
counted separately without changing registration or network state. The test
vectors are independent fixed bytes derived from the WLFW v01 TLV definitions
and `qmi_encdec` wire order, not merely a round trip through the encoder. The
state stops after IND_REGISTER completion and before MSA_MEM_INFO; it never
allocates MSA memory, sends a hardware request, claims FW_READY, or claims a
network interface.

The entire path remains host-side semantic replay only: it does not access the
real MPSS SMEM FIFO, prove WLFW service availability, exchange live QMI, or
create a network interface.

The reproducible report is `boot-handoff-audit.json` (SHA-256
`14c56f653107c571341db612800fa82d11b326ee6ce110811477a4c8c820ee72`), and
the combined A7 ownership report is `ownership-audit-a7.json` (SHA-256
`c8780ee0986baa4e50a9b640f44e81524a1725f08e6b832f6f8b70da04efabba`). Both
remain outside Git with the other firmware-analysis outputs. The result is
still `ownership=unknown`, `share_reclaim_allowed=false`,
`load_flow_ready=false`. The next required evidence remains an actual same-boot
bootloader/TZ handoff owner record or an independently reviewed safe read-only
hardware observation; boot artifacts, static packages and prior Android logs
must not be treated as that record.

### A6c build and read-back

The A6c image was built from commit `b6757c04` (implementation `c8a3e460`) and
packaged at
`E:\\WindowsData\\Project\\ios16\\img\\ab-runs\\a6c-mss-rehearsal-b6757c04-20261227-2346\\cheeseburger-b6757c04-20g81-a6c-mss-rehearsal.img`
(also `/Users/lss/ios16/ab-runs/a6c-mss-rehearsal-b6757c04-20261227-2346/`):
81,383,424 B, SHA-256
`4aa2c47ee933dcdb0a7160be535949e0d729dd01c141d345f61b5ae97dfbc765`.
Payload is `c9cd3ee76bd8162336fbbd6261e5e6bba3bb4e3f0b4e3b95e21ade557fa52824`;
payload-kernel is `58fe5028ac9c7b6a1fd00c410f58e72c56cc0c8ebe16db63afbaeee2d8984d1c`;
prepack kernel is `8c305722c4b8993183974341b7ee4af11c97d08674ceb90b7f5da94daf1133ec`;
ADT is `676524892da2e16842b3d250d2d87adc769f188d72c21b94a80540f72dc4c1c5`.
The command line remains 1020 B + NUL = 1021/1024 with
`cufsroot=1 offline-scaler-cpu=1 cufsmodem=1 cufsmodemrehearse=1`; no new
boot argument was added. `verify.json` reports all payload/kernel/ADT/trust
matches, trust validity and ADT trust-cache mapping true. `plan-audit.json` is
`ok=true` (SHA-256
`5ec30590de9980580cc0eaac3aa56baab669b47fa6098c859ceebf078c9069e8`);
`ownership-audit.json` SHA-256
`3a72f1445d17efb55f595fb111cacc16c3fd8130c1d5aff1276cff6cdda2f855`;
`rehearsal-audit.json` SHA-256
`911759fd2a9da970128e4dfb9debd389b57f4eb2961b87da976238202af2debf`.

Windows and Mac Cheeseburger tests are **132/132** (Mac skips the same 8
external samples); Mac component `-Werror` builds and `unixnu build kernel`
passed. The Windows and Mac archived directories have identical 30-file hash
sets. A6c was subsequently booted once and passed the complete COM audit; A6b
remains the previous hardware-functional baseline and A5 remains the fallback.

### A6c hardware result (complete COM pass)

One temporary `fastboot -s 16149951 boot` of the A6c image returned `rc=0` in
12.228 s. No flash, erase, reset, target mapping/write, SCM or Q6 start was
performed, and no retry was made. The 300-second capture recorded 7,300 UXNL1
frames / 5,667,589 payload bytes; the capture driver reported two USB frame
gaps (493 dropped non-heartbeat frames), while the heartbeat sequence remained
complete.

The new split record completed without clipping:

```text
CUFSMODRHY done ok=1 stage=0 reason=ok cleanup=1 segs=28 files=25 zero=3 failed-ph=0 name=none
CUFSMODRHY bytes file=56674141 mem=116483561 tail=59809420 gaps=956951 span=117440512
CUFSMODRHY res peak=31236160 win=31154176 reads=3496 blocks=13985 us=1866181
```

`log-audit.json` reports `status=observed_pass`, 28
complete `seg/ph` pairs, zero truncated lines, zero missing lines, no inferred
fields, maximum observed line length **172**, and **80 characters** of margin
under the 252-character cap. All 28 metadata/digest pairs were compared to the
offline 200908 rehearsal reference and matched (offset, filesize, memsize, tail,
gap and source SHA-256).

Stability over 300 seconds: 4,680 heartbeats, IDs 2..4681 with no gaps, all
`stage=18 err=0`; final `HB=4681 t=374334043` with `cpu=on=8`, `ui=stg=11`,
`live=1/1/1080x1920`. Both SHNGROOT windows and Data `mode=2 lba=19015354
blocks=10486081 bytes=42950987776` remained published. Fault counts were zero
for panic, kernel trap, Data abort, undefined instruction, 900E and UFS
timeout/reset. A7 ownership remains `unknown`, `share_reclaim_allowed=false`,
`load_flow_ready=false`; this run did not exercise the 112 MiB share, real
segment writes, final modem authentication or Q6 startup.

Evidence is under
`E:\WindowsData\Project\ios16\img\ab-runs\a6c-mss-rehearsal-b6757c04-20261227-2346\on-device-20261227-235827\`:
`com.txt` SHA-256 `87dd19103fbeade1d7efff42ba2a69d457b4a5a70865a485ebbfeca4cf4e631e`;
`summary.json` `fb4c72dcc4b8887ea21bbf77b80901b0603a7bfbe1d4a406972a85b189002c7e`;
`log-audit.json` `24124eb2ef7c6227d5d51400afd953a296654bc5617841df056fd5465a037f45`;
`segment-check.json` `7c6cec23e6665d54d955c4d69d80a5b3b5b766f6acccf89f02168d54289daace`;
`key-lines.txt` `9c38e8fd2222484e9f00826c9e10b12f08d22d1413f5ccd149b61c9dd3c7585e`;
`fault-scan.txt` `90c36267daa6b519066873e0a1ed92b68f271b606c145a59a2688163f2c8bd11`;
and `fastboot-boot.txt` `409892b873c2be98b6cb564f0e5e5892b086ace580e184c6b55425ea8588d346`.

**Status: A6c bounded ordinary-buffer rehearsal passed on hardware with the
complete COM audit; no device retry was performed.** A6b is the previous
hardware-functional baseline and A5 remains the fallback. The A7 ownership gate
remains closed; no full-range share, real segment load, final authentication or
Q6 start is authorized by this result.
