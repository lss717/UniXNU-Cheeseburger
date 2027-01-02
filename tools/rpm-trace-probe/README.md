# Android RPM-SMD NoWait passive trace probe (offline draft)

This directory is an offline, review-only kit for the next Android acquisition.
It does not build or boot an image, and nothing here is a hardware result.

## Baseline verdict

The B3e `boot_id` identifies one Android boot, but the capture contains no
`uname`, `/proc/version`, kernel config, boot-image hash, fingerprint, or live
module metadata.  Its only version statement is the report label "Android 10".
Therefore the B3e kernel identity remains **unknown**.

Local artifacts, audited in `kernel-baseline-audit.json`:

- `img/android-dmesg-ramoops.txt`: historical `4.4.153-blu_spark-CUSTOM`
  (gcc 9.1, 2019-05-27); not the B3e capture and not a baseline.
- `img/vendor-cheeseburger-boot-reference.img`: boot image extracted from the
  201203 OTA reference package; decompressed kernel is
  `4.4.205-perf+` built 2020-12-03.  It is not the current 200908 fingerprint
  baseline.
- `img/a7-boot-handoff-20261228/cheeseburger_23_O.01_200908.ops`: contains a
  200908 `boot.img` candidate at the settings.xml offset.  Its raw bytes are
  22,345,000, raw SHA-256 `283ceff4...`, 4 KiB-padded SHA-256
  `b41bc7f4...` (matches the OPS Settings field).  Its gzip kernel decompresses
  to `4.4.205-perf+ ... Tue Sep 8 00:25:59 CST 2020`; embedded DTB SHA-256
  `29a50c3e...` matches `img/vendor-kernel.dtb`.  This is the strongest
  local candidate, but it is a package artifact, not a readback from the
  currently installed boot partition and not proof of the B3e boot.
- `img/wifi-fpd/lineage-9932c9e3-src/...`: reference source tree, Makefile
  `4.4.302`; no `.git` metadata.  `lineage_oneplus5_defconfig` does not match
  the observed stock tracefs capabilities (it has no explicit TRACING/FTRACE
  lines and has BPF_SYSCALL=y, whereas the stock package configs have
  TRACING=y, FTRACE=y, FUNCTION_TRACER=n, KPROBES=n, BPF_SYSCALL=n,
  MODULE_SIG_FORCE=y).  It must not be called "same version".
- Vendor modules were subsequently extracted from the 200908 OPS `vendor.img`
  sparse image (`tools/rpm-trace-probe/vendor-module-audit-20261229.json`):
  `qca_cld3_wlan.ko`, `wil6210.ko`, `msm_11ad_proxy.ko`.  All three carry
  vermagic `4.4.205-perf+ SMP preempt mod_unload modversions aarch64`,
  PKCS#7 signatures (SHA-512, build-time key `E8:E3:D2:F8:0E:60:18:2B`), and
  non-empty `__versions` sections (423/220/83 entries).  Cryptographic trust
  against the current running kernel key still needs vmlinux/System.map or the
  corresponding public key and was not claimed.
- Official OnePlus Q10 source reference: `OnePlusOSS/android_kernel_oneplus_msm8998`
  branch `oneplus/QC8998_Q_10.0`, commit
  `2103804389449d228b7b1080b99ccdbab7148668` has Makefile `4.4.205`.
  Its `drivers/soc/qcom/rpm-smd.c` (`2dd8fd79…`) and
  `include/trace/events/trace_rpm_smd.h` (`5610b4fe…`) are byte-identical to
  the local reference files; the PVT1 DTS hash also matches.  This is the
  right source candidate for a future exact-source build, but it is not proof
  that the B3e boot used that tree.  The official tree also contains
  `drivers/misc/bootloader_log.c` (`5dbcb4c8…`), which exposes the XBL log
  region through `/proc/bootloader_log`; the local Lineage reference tree does
  not contain that driver.
- Toolchain preparation: the official Q10 4.4.205 tree is cloned at
  `img/OnePlusOSS-kernel-Q10-21038043`; the Lineage aarch64-linux-android GCC
  4.9 prebuilt is at
  `img/toolchains/aarch64-linux-android-4.9-lineage-5e030eaf` (commit
  `5e030eafe024784a73cdf47e6936ac0dbfc763dc`, 4.9.x/20150123 markers,
  Linux x86_64 ELF).  It cannot execute natively on Windows; in WSL its
  Python wrapper reported `real-aarch64-linux-android-gcc (GCC) 4.9.x
  20150123 (prerelease)` and a trivial aarch64 C object compiled successfully.
  The passive trace patch passes `git apply --check` in the official Q10 tree.
  A later WSL offline build of the unpatched and patched official tree
  succeeded (see "Offline kernel build verification" below); no bootable
  image was produced.

`scripts/cheeseburger_android_kernel_baseline_audit.py` reproduces the JSON on
a host that has the external `img/` artifacts.  Before a kernel build, run the
minimal read-only checklist listed in `minimal_readonly_acquisition_when_authorised`
in that JSON on the same boot, with explicit user authorization.  The boot
comparison is exact: read exactly 22,345,000 bytes from offset 0 and compare
raw SHA-256 `283ceff4…`; the whole 64 MiB partition hash and the 4 KiB-padded
OPS hash are different scopes and must be reported separately.

A follow-up same-boot ADB read-only capture on 2026-12-29 succeeded at the
shell level (`tools/rpm-trace-probe/android-metadata-20261229.json`):
`ro.build.fingerprint` is `OnePlus/OnePlus5/OnePlus5:10/QKQ1.191014.012/2009080001:user/release-keys`,
but `uname` and `/proc/version` are exactly
`Linux version 4.4.205-perf+ (OnePlus@rd-build-106) (gcc version 4.9.x 20150123 (prerelease)) #1 SMP PREEMPT Thu Dec 3 03:34:06 CST 2020`,
which exactly matches the **201203 OTA boot reference**, not the 200908 OPS
boot candidate (Sep 8 2020).  `/proc/config.gz` raw SHA-256
`683da4a4...` matches the embedded config of both stock candidates and has
TRACING=y, FTRACE=y, FUNCTION_TRACER=n, KPROBES=n, BPF_SYSCALL=n,
MODULE_SIG_FORCE=y, MODVERSIONS=y.  The current boot_id digest
`47b644e2...` differs from the historical B3e digest `6696eb8b...`, so current
metadata cannot retroactively identify B3e.

Unprivileged ADB could not read the boot partition (`dd` printed Permission
denied), `/sys/firmware/fdt`, `/proc/cmdline`, `/proc/bootloader_log`, or
vendor module files.  Therefore the installed boot image raw hash remains
`unknown`.  The two candidate lengths are distinct: the 200908 OPS boot
candidate is 22,345,000 B (`283ceff4...` raw); the 201203 OTA boot reference
is 22,340,904 B (`453ccf0c...` raw).  The running `/proc/version` string
matches the 201203 reference, while the system fingerprint still says 200908;
neither candidate is a live boot-partition readback.
`probe_build_judgment.build_now` remains false.  Official source, the GCC 4.9
toolchain, patch applicability, vendor-module vermagic/MODVERSIONS shape, and
a full offline kernel/module compile are now verified.  Remaining blockers for
any bootable image are installed-boot provenance, a reviewed vendor-module
signing-key trust plan under `MODULE_SIG_FORCE=y`, and boot-image packaging,
cmdline/ramdisk pairing and signing review (see below).

## Offline kernel build verification (2026-12-29)

Done in WSL Linux filesystem only; no device access, no image packaging.

- Source: official `OnePlusOSS/android_kernel_oneplus_msm8998`, branch
  `oneplus/QC8998_Q_10.0`, commit
  `2103804389449d228b7b1080b99ccdbab7148668` (Makefile `4.4.205`).
- Toolchain: GCC 4.9 prebuilt commit
  `5e030eafe024784a73cdf47e6936ac0dbfc763dc`, wrapper shebang adjusted for
  WSL and a `python3` shim on `PATH`.
- Config: exact current-device `/proc/config.gz` (`683da4a4...` raw, `639ced4a...`
  gzip).  `olddefconfig` produced 0 diff lines; `kernelrelease`
  `4.4.205-perf+` for both builds.
- First blocker: host GCC 13 default `-fno-common` broke `scripts/dtc/dtc`
  (`multiple definition of yylloc`).  Worked around only with
  `HOSTCFLAGS=-fcommon`; `CONFIG_MODULE_SIG_FORCE` and `CONFIG_MODVERSIONS`
  were **not** disabled.
- Command (both builds):
  `PATH=/home/ls/ios16/toolbin:$PATH make -C <source> O=<out> ARCH=arm64
  CROSS_COMPILE=/home/ls/ios16/toolchain-aarch64-4.9-5e030eaf/bin/aarch64-linux-android-
  HOSTCFLAGS=-fcommon -j$(nproc) vmlinux modules`

| Artifact | Unpatched | Probe (passive trace patch) |
| --- | --- | --- |
| `vmlinux` bytes | 280,935,736 | 280,983,576 |
| `vmlinux` SHA-256 | `257668c9...` | `19b702d0...` |
| `System.map` SHA-256 | `41640813...` | `9163a904...` |
| `Module.symvers` SHA-256 | `496d8e83...` | `496d8e83...` (identical) |
| `rpm-smd.o` SHA-256 | — | `8fd7e08f...` (596,944 B) |

All five tracepoints (`rpm_smd_wait_add`, `rpm_smd_send_result`,
`rpm_smd_ack_process`, `rpm_smd_glink_rx_filtered`, `rpm_smd_wait_return`) are
present in both the compiled `rpm-smd.o` and the linked probe `vmlinux`
(including `__tracepoint_*`, `perf_trace_*`, `trace_event_raw_event_*`
symbols).  The patch does not change exported-symbol CRCs.

Vendor-module CRC audit against the rebuilt `Module.symvers`:

- 200908 OPS vendor modules: `qca_cld3_wlan.ko` 423/423,
  `wil6210.ko` 220/220, `msm_11ad_proxy.ko` 83/83 matched, 0 mismatch,
  0 missing.
- 201203 OTA vendor modules: 423/423, 220/220, 83/83 matched likewise.

This is CRC compatibility only, not signature trust and not proof of what is
installed on the phone.  The vendor modules are PKCS#7 signed by build-time
keys (`E8:E3:D2:...` for 200908, `F5:0A:C7:...` for 201203); the rebuilt kernel
generated its own key (`D0:6C:B8:...`) and `CONFIG_MODULE_SIG_FORCE=y` is still
on, so the stock vendor modules would not be trusted by the rebuilt kernel by
default.  No `MODULE_SIG`/`MODVERSIONS` check was disabled to make this pass.
Machine-readable details:
`offline-kernel-build-audit-20261229.json` and
`ota-201203-vendor-module-audit-20261229.json`.  The live boot-partition hash
remains `unknown` (unprivileged ADB cannot read it).

## Passive trace patch (v2, 2026-12-29)

`lineage-9932c9e3-passive-trace.patch` now touches five files (official Q10
commit `2103804389449d228b7b1080b99ccdbab7148668`): `include/trace/events/trace_rpm_smd.h`,
`drivers/soc/qcom/rpm-smd.c`, `include/soc/qcom/rpm-smd.h`,
`drivers/regulator/rpm-smd-regulator.c` and `drivers/clk/msm/clock-rpm.c`.
It adds passive tracepoints and id-returning internal send helpers only; it
does not change RPM send/wait/ACK/delete behavior or the wire format.  The
rebuilt probe kernel is recorded in
`passive-trace-v2-build-audit-20261229.json` (vmlinux `36ddaa72...`,
`Module.symvers` `e71b39a2...`; only `rpm_regulator_get` CRC changed,
0x1a3dca8b -> 0x2efbc39f, and none of the audited vendor modules import it;
all 423/220/83 ×2 module CRCs still match; `MODVERSIONS` and
`MODULE_SIG_FORCE` kept).

- `rpm_smd_wait_enter(call_id, msg_id, noirq, standalone, comm)` and
  `rpm_smd_wait_return(call_id, msg_id, rc, path, noirq, pre_acked, comm)`:
  every normal/noirq wait call has a unique `call_id`; every return path
  (0 invalid, 1 sentinel, 2 standalone, 3 missing entry, 4 normal/pre-completed,
  5 noirq polled) carries the same id, message id, thread and return code.
  Early returns are explicit and never treated as ACK results.
- `rpm_smd_wait_add(msg_id, delete_on_ack, rc)` and
  `rpm_smd_send_result(msg_id, msg_size, ret, set, noirq, noack)`: as before;
  `delete_on_ack`/`noack` distinguish NoWait from WaitAck.
- `rpm_smd_ack_process(msg_id, err, had_entry, matched, delete_on_ack, deleted,
  already_acked)`: adds `already_acked` so duplicate ACKs are detected.
- `rpm_smd_glink_rx_filtered(msg_id, err)`: preserved for GLINK no-node paths.
- `rpm_smd_reg_request(seq, name, comm, pid, res_type, res_id, modified_mask,
  enable, voltage, current, pin_enable, pin_mode, pin_v1, mode_bob)` and
  `rpm_smd_reg_aggregate(seq, name, ... send_a/send_s, modified masks,
  wait-ack flags, before/after aggregate values)`: record the consumer-side
  request (driver object name + calling task/comm + modified fields) and the
  aggregate before/after state for the same `seq`.
- `rpm_smd_reg_send(seq, set, noirq, noack, wait_ack, msg_id, rc)`: joins one
  aggregate to the actual wire `msg_id`/send result, including the no-ack or
  noirq paths (via `msm_rpm_send_request_noack_id` / `..._noirq_id`).
- `rpm_smd_clk_vote(seq, name, comm, pid, res_type, res_id, context, value,
  prev_value, msg_id, rc, dedup, noirq)`: clock-side request with the
  previous/new (peer-aggregated) vote and its actual wire `msg_id`; dedup
  votes that never reached the wire are marked `msg_id=0, dedup=1`.

A request-time consumer name such as `vendor:bt_wcn3990` is **not** available
inside the RPM regulator driver; the driver object (`pm8998_l7` vs
`pm8998_l7_pin_ctrl`) plus the calling thread/comm are recorded.  Event-time
consumer attribution therefore remains limited; do not claim a per-transaction
`bt_wcn3990` owner from these events alone.

## Offline parser (v2)

`scripts/cheeseburger_rpm_noack_probe.py` consumes tracefs text emitted by the
patch and classifies each message id:

- WaitAck success/failure requires a matching
  `wait_enter/return` pair by `call_id` (same `msg_id`, `noirq`, thread/comm),
  an accepted `send_result(noack=0, ret==msg_size)`, and
  `ack_process(matched=1, err == return rc, already_acked=0,
  delete_on_ack=0, deleted=0)`, with the ACK not after the wait return.
  Early returns (`path 0..3`), unpaired calls, duplicate ACKs, ACKs after the
  wait return, missing entries and mismatches are explicit non-success
  outcomes.
- NoWait success/failure requires `wait_add(delete_on_ack=1, rc=0)`, accepted
  `send_result(noack=1)`, and `ack_process(matched=1, deleted=1,
  already_acked=0)`; no wait call may be present for the same message.
- Regulator/clock links are joined **only** by explicit `seq`/`msg_id` ids:
  a `reg_send` links its `seq` to a `reg_request` and `reg_aggregate`; one
  aggregate can feed more than one wire transaction (active+sleep) and that
  multi-send status is reported; aggregates with no wire send are counted in
  `regulator_aggregates_without_wire_send`; missing/duplicate ids are
  ambiguous and never guessed by time or PID.  Clock `dedup` votes are counted
  in `clock_dedup_votes_not_sent`.
- Legacy captures (B3e) still parse with zero probe events and remain
  `legacy_capture_lacks_probe_fields` for all 31 candidates; old v1
  `wait_return`/`ack_process` lines without `call_id`/`already_acked` cannot
  upgrade a WaitAck.
- Evidence classes, capture-integrity requirements (full 8-CPU stats, zero
  lost/overrun, comparable clock, same boot) and `runtime_eligible` rules are
  unchanged.  Synthetic fixtures remain non-hardware evidence.

Temporary diagnostic image review checklist (plan only; no image is generated
here) is maintained in `CHEESEBURGER-RPM-20G81.md` R2.12 and
`CHEESEBURGER-BLUETOOTH-20G81.md`: preserve Magisk/root for tracefs and
`debug_mask`, precheck the new `/sys/kernel/debug/tracing/events/rpm_smd/*`
names before touching BT, RAM-only `fastboot boot`, no flashing/Data/OTG
changes, dual-baseline (201203 kernel version string / 200908 fingerprint)
record, stop on missing events or lost data, and restore `debug_mask=0` /
trace instance / Bluetooth state afterwards.

## WLAN/WiGig module dependencies and minimal Bluetooth acquisition (2026-12-29)

Machine-readable evidence: `wlan-bt-dependency-audit-20261229.json` (offline
source/config/init/certificate/capture-correlation audit; no device access).
A matching `offline-kernel-build-audit-20261229.json` was updated because the
earlier "rebuilt key" value was the **baseline** build's key; the probe build
has a distinct cert/key (below).

Short answer:

- **Android boot**: no evidence that stock WLAN module load failure blocks it.
  `qca_cld3_wlan.ko` is loaded by `insmod` in vendor `init.target.rc` inside
  `on boot`; `msm_11ad_proxy` is loaded by `modprobe` via `exec` in
  `on early-init`; `wil6210` is demand-loaded from its PCI modalias.  Failing
  `insmod`/`modprobe` is logged and the init action continues; no
  `wait_for_prop`/`sys.boot_completed` gate depends on these modules.  This is
  source/init-script inference, not an on-device fault-injection test.
- **ADB**: independent.  `adbd` is `class core` and enabled by USB property
  triggers in `init.usb.rc`; no WLAN module dependency.
- **Bluetooth toggle**: `bluetooth-power.c` is built-in
  (`CONFIG_MSM_BT_POWER=y`) and its compiled object has no cnss/icnss
  references.  `CONFIG_CNSS` is **not set**, so the
  `#if defined(CONFIG_CNSS) && defined(CONFIG_CLD_LL_CORE)` `cnss_get_platform_cap`
  path compiles to the `#else` returning `false`.  `CONFIG_RFKILL=y`,
  `CONFIG_SERIAL_MSM_HS=y`, `CONFIG_MSM_RPM_SMD=y` and
  `CONFIG_REGULATOR_RPM_SMD=y` are built-in; the BT HAL binaries contain no
  `wlan`/`cnss`/`icnss`/`qca_cld`/`wil6210` strings.
- **RPM sampling baseline**: the BT-side request sequence is still valid, but
  the **aggregate** RPM state is not identical to a stock Android boot.  BT
  shares `pm8998_s5` with `msm_11ad_proxy`/`wil6210` (`vddio`), `ldoa7/17/25`
  with `icnss` pin-ctrl consumers (`regulator-l7/17/25-pin-ctrl`), `pm8998_s3`
  with camera consumers, and clock `rf_clk2_pin` with `icnss`
  (`cxo_ref_clk_pin`).  `icnss` (`CONFIG_ICNSS=y`, built-in) enables its
  regulators/clock on WLFW server arrival and, after FW_READY, only keeps them
  on if a WLAN driver has registered; if `qca_cld3_wlan.ko` fails to load it
  stays off.  The stock Android B3e capture was taken with WLAN active, so its
  shared-rail/clock ambient votes are not the XNU BT-only baseline.

Module load timing (vendor 200908 and 201203 init scripts are identical):

| Module | Load point | Failure fatal? |
| --- | --- | --- |
| `msm_11ad_proxy.ko` | `init.qcom.rc` `on early-init`, `modprobe` | no (WiGig only) |
| `wil6210.ko` | depends on `msm_11ad_proxy`; loaded on PCI modalias | no known boot/BT dep |
| `qca_cld3_wlan.ko` | `init.target.rc` `on boot`, `insmod` | no (Wi-Fi unavailable/retry) |

Boot reference comparison (200908 OPS boot candidate vs 201203 OTA boot
reference): both have the same page size 4096, header version 0, second size 0,
**identical ramdisk** (808,882 B gzip; decompressed 1,893,120 B, SHA-256
`6e8abf40...`, minimal system-as-root cpio with `init` + `verity_key`),
**identical embedded DTB** (8,345,201 B, SHA-256 `29a50c3e...`, same as
`img/vendor-kernel.dtb`) and identical cmdline.  The kernel gzip/raw hashes,
kernel size (21,524,776 vs 21,524,248), `os_version` (`0x14000146` vs
`0x1400014b`) and total image sizes (22,345,000 vs 22,340,904 B) differ.

Certificate trust (corrected; probe build is not the baseline build):

- Stock 200908 kernel embeds module-signer cert serial `E8E3D2F80E60182B`
  (DER SHA-256 `61a6b644...`) and it verifies the 200908
  `qca_cld3_wlan.ko` PKCS#7 signature.
- Stock 201203 kernel embeds cert serial `F50AC7D69A8E68B0` (DER SHA-256
  `25cc5e7d...`) and verifies the 201203 `qca_cld3_wlan.ko`.
- Rebuilt baseline cert SHA-256 `4f8e5fd6...`, key-id/serial
  `D06CB844D9E22DAA...` (modinfo prefix `D0:6C:B8:...`).
- Rebuilt probe cert SHA-256 `63a3848b...`, key-id/serial
  `1045A36E594EF08D...` (modinfo prefix `10:45:A3:6E:59:4E:F0:8D`); the probe
  `vmlinux` embeds the probe cert, not the baseline cert.
- `CONFIG_MODULE_SIG_FORCE=y` and `CONFIG_MODVERSIONS=y` stay enabled.
  Neither rebuilt kernel trusts the stock vendor modules by default.  No
  private key is required for this audit; full Android compatibility needs a
  separately reviewed signing-trust plan.  Minimal BT bring-up does not
  depend on the three WLAN/WiGig modules.

B3e capture correlation and missing evidence:

- Same boot (boot_id SHA-256 `6696eb8b...`, not the current `47b644e2...`),
  trace clock `global`, window `[1496.970485, 1540.826563]`, 0 drops/overrun.
- dmesg `RPM req` gives `msg_id` + resource + KVP key/value; trace
  `rpm_smd_send_active_set` gives the same `msg_id` + resource; they are joined
  by unique `msg_id` and ±2 ms phase cluster.  `rpm_smd_ack_recvd` gives
  `ctx/msg_id/errno`; observed `DEADFEED` is a waiter-wake sentinel, not ACK
  success.  Regulator/clock tracepoints + same-PID/time + phase
  `regulator_summary` (`vendor:bt_wcn3990` use_count 1→0→1→0) give only
  phase-level BT consumer attribution.  The 31st candidate `msg_id=29502`
  (`clk2/id0`) is not a B3d BT resource and is excluded; 30 BT transactions
  remain (OFF 10 + ON 10 + OFF 10).
- Missing (blocked offline): strict ACK proof needs same-boot
  `wait_enter/wait_ret` with `call_id/pid/ret`; event-time consumer attribution
  needs consumer/use_count on regulator/clock events; `msg_id=29502` consumer
  identity is unknown (comm not captured); absolute XNU shared-rail baseline is
  not B3e.  Next minimal action is to replay B3e as BT-consumer-only and flag
  shared icnss/wil6210/camera consumers; a new same-boot instrumented capture
  is only for strict ACK/consumer proof and needs separate authorization.

## XNU AP FIFO handoff (R3)

The same-boot Android trace can establish only the Android RPM-SMD behavior.
It cannot prove that the preceding XBL/ABL/UEFI/TZ user of the shared AP FIFO
exited or released ownership before XNU.  The local 200908 boot-chain audit
(`img/a7-boot-handoff-20261228/boot-handoff-audit.json`) found static XBL/TZ
artifacts and a static TZ dispatcher with no per-range VMID/owner query; it
reports `ownership=unknown`, `runtime_owner_evidence_present=false`, and
`share_reclaim_allowed=false`.

The only local **same-boot boot-chain channel** found is the official Q10
`drivers/misc/bootloader_log.c` `/proc/bootloader_log` procfs interface.  It
maps the DT `bootloader_log_mem@9fff7000` region (DT size 1 MiB; XBL AddMem
names a 32 KiB Log Buffer, unresolved), and the historical Android dmesg
(lines 206-207) confirms `XCB bootloader_log_probe` / `bootloader_log!` in
that older boot.  In the current online Android boot, the unprivileged
`adb shell` received `Permission denied` for `/proc/bootloader_log`, so it was
**not read and no raw content was saved**.  Its content is unknown; it may or
may not contain the exact AP FIFO
`0x778000/0x7000`, index `0x778204/0x778900`, owner and release/cleanup
record, and a nonce proving same boot.  The next safe, separately authorized
step is therefore a same-boot read-only `cat /proc/bootloader_log` (with
revised redaction/length handling), not an XNU direct mapping.

If that existing interface lacks the required named FIFO/owner/cleanup fields,
the shortest missing upstream artifact remains a same-boot record or an
independently reviewed security-world/XPU query.  UEFI memory map, empty
queues/indices, pmap state, TZ strings, static XBL/TZ strings, and Android ACK
results are insufficient; R3 stays paused and production remains closed.

## UEFI DXE RPM handoff producer audit (2026-12-29, offline)

Static evidence is recorded in `uefi-rpm-handoff-audit-20261229.json`.  The
packaged UEFI FD (`95fcebb2...`) expands to a DXE blob (`0da47f67...`) that
contains exactly one `GlinkDxe.efi` (`7937a8bb...`) and one `NpaDxe.efi`
(`c5b1549f...`).  Both drivers register `gEfiEventExitBootServicesGuid`
callbacks:

- GlinkDxe's callback at `0x4c18` constructs the 48-byte
  `GLINK_SSR_DO_CLEANUP("apss")` message, opens `glink_ssr`, submits it with
  `glink_txv`, and polls; it neither writes a same-boot handoff record nor
  reads/validates `cleanup_done`, the AP FIFO indices, or other writers.
- NpaDxe's callback at `0x1548` closes its GLINK channel (GlinkDxe protocol
  vtable `+0x20` -> `glink_close`) and uninstalls its protocols.  It is a real
  RPM client, but this static path does not prove that in-flight RPM requests
  drained or that a remote completion was observed.
- Both depex records are TRUE; callback order and TZ/HYP exclusivity remain
  unproven.  A2b.23's successful VERSION/OPEN exchange proves reachability at
  that time, not ownership.

Therefore the packaged UEFI cleanup callbacks are a candidate producer, not a
same-boot proof.  Do not enable the Native VERSION/OPEN path from this
evidence.  The next sound step is an instrumented/reviewed UEFI record (boot
nonce, FIFO base/range, four indices/state, last owner, cleanup result,
ordered timestamp) passed through an agreed ADT/SMEM location; XNU should keep
its verifier default-off and reject missing/mismatched records.  No SCM,
RPM/SSR, power, pin or Data action is implied by this audit.

### R2.14 deep control-flow and DxeCore dispatch audit (2026-12-29)

`uefi-rpm-handoff-deep-audit-20261229.json` (SHA-256
`b55fdf05c0ed0cbe2c98f98e4d3a079e879e406cd4060dc342a8d687b77accf0`) records
the deeper follow-up:

- GlinkDxe's `glink_ssr` open configuration supplies only a state callback
  (`0x4c0c`, writes the event word to the stack state; 0 = connected) and
  no-op data/tx callbacks.  The callback does not queue an RX intent
  (`glink_queue_rx_intent` is not called), does not call `glink_close`, has
  no timeout around either loop, and never parses/validates a `cleanup_done`
  message.  **R2.15 correction:** the post-`glink_txv` loop's `0x3d20` is not
  a transport poll call.  It loads `[channel+0x48]` and calls
  `[transport+0x98]`, which this RPM xport resolves to `0x5610`, a
  `wait_link_down`-shaped predicate: 1 iff all four TX/RX read/write indices
  are zero, otherwise 0.  `0x3d20` returns true only when the callback's low
  byte is zero, so the loop continues while any index is nonzero and exits
  when all four are zero (or on any hypothetical nonzero low byte), without
  advancing an RX tail or classifying an error.
- The used DxeCore is exact-rebuildable: embedded DxeCore is 344,064 bytes
  at expanded-DXE offset `0x40c`, SHA-256 `9369a8f9...`, matching the
  `DEBUG_CLANG38` build output from the `edk2-msm8998-186b2512` feed
  (`c4cf20d`, EDK2 `e7aac7fc13`, edk2-platforms `35a84b18`).  Relevant map
  RVAs are CoreExitBootServices `0x2bc0`, CoreCreateEventEx `0x40f0`,
  CoreDispatchEventNotifies `0x4130`, CoreNotifyEvent `0x42b0`,
  CoreNotifySignalList `0x4360`, CoreSignalEvent `0x4490`.
- `CoreTerminateMemoryMap` runs before the ExitBootServices group is
  signalled.  Event creation inserts signal events at the head of
  `gEventSignalQueue`; `CoreNotifySignalList` queues them in that order and
  `CoreReleaseEventLock`/`CoreRestoreTpl` dispatch them.  Both callbacks use
  TPL 8, so equal-TPL callbacks run in reverse registration order.  Under
  this build NpaDxe must initialize after GlinkDxe because it locates the
  Glink protocol first; its callback therefore runs before GlinkDxe's.  The
  callback return is void and is discarded by CoreDispatchEventNotifies.
- A truthful default-off producer needs a buffer allocated before the final
  memory map, an idempotent response to EBS retries, and a DarwinBoot
  post-EBS copy into a pre-existing ADT placeholder before `DarwinEnter`.
  The feed has DxeCore source but only prebuilt GlinkDxe/NpaDxe binaries;
  GLinkLib/Npa source is missing.  A separate observer driver cannot obtain
  GlinkDxe's private `glink_ssr` result, so no truthful producer can be
  built from this feed alone.  The shortest missing path is the reviewed
  vendor GLinkLib/Npa source or a platform-provided same-boot record.

### R2.15 RPM xport intentless and 0x3d20 correction (2026-12-29, offline)

`uefi-rpm-glink-transport-audit-20261229.json` (SHA-256
`e6821520e31da83fec0e66a4d29dc9e047ce31f223aabafa7f7f80c57cb38890`) corrects
the R2.14 inference boundary using the packaged GlinkDxe bytes (embedded
`0x13dc64`, SHA-256 `7937a8bb...`; disassembly copy has identical `.text`):

- `set_version` at `0x4f80` returns `3` = `GCAP_SIGNALS(1) | GCAP_INTENTLESS(2)`.
  Therefore the RPM xport is intentless: no `glink_queue_rx_intent` is needed
  for a DATA frame.  The no-op `glink_ssr` callbacks only mean the upper layer
  does not parse or expose the payload; they do not prove data cannot arrive.
- `xport_rpm_poll` is the separate function at `0x5150`.  It reads the RX ring
  at `[xport+0xc8]`, dispatches only commands `{0,1,2,3,4,9,11,15}`, and
  returns 0 for both an empty queue and a drained queue.  Unsupported commands
  and malformed sizes enter the `0x53ec`/`0x54d4` -> `0x4bd8` assert/deadloop
  path.  Command 9 (`TX_DATA`, handler `0x53fc`) delivers a packet context to
  `core_if+0x58` without an RX intent; RX read-index (`[rx_desc+0]`) advances
  after the callback returns, at `0x5510`, to the 8-byte-aligned frame end.
- The cleanup callback's `0x3d20` loop still never calls `0x5150`: it waits on
  `0x5610`'s all-four-indices-zero predicate.  `xport_rpm_poll` can consume
  frames and advance the RX read index only if some other execution context
  calls it; that alone does not identify a matching `CLEANUP_DONE`.
- `cleanup_done` is a DATA payload on the `glink_ssr` channel, not a distinct
  command.  The fixed `seq_num=0` in UEFI's `do_cleanup_msg` cannot exclude a
  stale `(version=0, response=1, seq=0)` response without same-boot/session
  binding and an after-request ring/trace cursor.  The shipped callback has
  no such parser or record.  A2b.23's later `glink_ssr` OPEN is not cleanup
  confirmation.
- DxeCore source is rebuildable, but DxeCore alone can see only callback
  dispatch order; `EFI_EVENT_NOTIFY` has void return and cannot expose
  GlinkDxe's private `wait_link_down` result or RX payload.  With no reviewed
  GlinkDxe/xport hook or platform XPU/access-trace record, the result remains
  **unknown**; keep R3 paused and the production gates false.
- Host-only synthetic replay: `scripts/cheeseburger_uefi_glink_replay.py`
  and `tests/build/test_cheeseburger_uefi_glink_replay.py` cover the four
  index predicate, no-poll wait/timeout, intentless DATA delivery and tail
  advance, wrong channel, stale fixed-seq=0, wrap, truncation/overwrite,
  unsupported/TX-completion commands, and OPEN not being cleanup.  The replay
  is a model, not captured hardware evidence.

### R2.16 APSS link-reset control flow and dynamic replay (2026-12-29, offline)

`uefi-rpm-reset-audit-20261229.json` (SHA-256
`71c32a87f663d28ff6e2575d166cf59cf6b7a55de44776fb74ab9ffa597743ba`) records
the R2.16 follow-up:

- The inspected Qualcomm U-Boot v3 `glink_rpm_remove` reference sends a
  48-byte APSS `do_cleanup` with `seq_num=1` only after the link is started and
  `glink_ssr` is announced; it then waits for all four TX/RX indices to be zero
  (100 ms bound) without reading the RX FIFO. The reference explicitly says
  the RPM resets the link for an APSS cleanup and its completion is the
  four-index zero condition, not a required `CLEANUP_DONE` reply. MSM8998 was
  not in the tested SoC list, so this is a hypothesis for the local board, not
  a guarantee.
- The packaged UEFI `0x4c18` callback sends the same 48-byte layout except
  `seq_num=0`, has no started/announced precheck, and has no timeout:
  - `0x4cec -> glink_open 0x30f0`; on failure `0x4cf0 -> 0x4d34` returns
    normally before TX or wait.
  - Connected wait `0x4cf4..0x4d08` calls `0x3c68`, which resolves
    `[channel+0x48]+0x88` to `0x5150` `xport_rpm_poll`; that pre-TX loop may
    consume RX frames and advance RX read index (`0x778900`).
  - TX `0x4d0c -> glink_txv 0x34b0` calls `transport+0x60 = 0x50c8` ->
    `xport_send_cmd 0x4da8`. `0x4da8` checks free space, copies a wrapped
    64-byte TX_DATA frame, and publishes the TX write index at `0x4ec0`
    (`0x778204`) synchronously before `xport_send_cmd` returns 0 and before the
    `0x4bec` doorbell. No asynchronous publication queue exists in this path;
    a full ring returns 4 and never publishes.
  - Post-TX wait `0x4d28 -> 0x3d20 -> [transport+0x98] = 0x5610`: `0x5610`
    performs four separate reads (TX write, TX read, RX write, RX read, with
    short-circuit). It returns 1 iff those reads are all zero. `0x3d20`
    returns true on a zero low byte, so exact-image `0x5610` exits only when
    one sequential scan sees all zero. It does not poll, does not advance RX
    read index, has no barrier/lock/re-read, and can accept a mixed transient
    scan. Initial probe zeroing and the separate `0x55ec` SSR-shaped local
    reset are additional local write paths for `0x778204`/`0x778900`.
- Callback normal return is not sufficient by itself: the early `glink_open`
  failure branch returns normally with no TX or wait, and `EFI_EVENT_NOTIFY`
  returns void. If a same-boot, image-bound record proves the callback entered
  with `open_status=0`, reached the post-TX wait with callback RVA `0x5610`,
  and returned, that proves one sequential four-read scan saw all zero; it
  still does not prove publication, stability, or global exclusion.
- DxeCore alone can only observe callback entry/return/order (and even that
  requires an injected wrapper); it cannot see `glink_open` status, `0x4ec0`
  publication, or `0x5610` read values. The minimal truthful record needs a
  reviewed GlinkDxe/xport hook or platform XPU/access trace. DarwinBoot already
  has up to three `GetMemoryMap`/`ExitBootServices` attempts and a 184-byte
  pre-existing `RpmObservation` ADT placeholder, but currently writes only
  memory-map overlap and goes directly to `DarwinEnter` after EBS success. A
  default-off producer would need a preallocated non-overlapping buffer, an
  armed nonce/boot/session/attempt identity, idempotent handling of failed EBS
  attempts, and a post-EBS validated copy into a pre-existing ADT placeholder
  before `DarwinEnter`; XNU would reject every missing/transient/unverified
  field and keep both production gates false.
- Host replay now has 20 unit tests: the original 12 plus 8 dynamic R2.16
  tests in `scripts/cheeseburger_uefi_glink_replay.py` and
  `tests/build/test_cheeseburger_uefi_glink_replay.py`. The positive synthetic
  case reports only `consistent_with_stable_reset`; negatives reject initial
  all-zero, unpublished TX, early open return, single-index wrap, empty queue
  with nonzero indices, transient zero then active, mixed sequential sampling,
  wrong FIFO, cross-boot/retry, missing record, timeout, EBS failure, and
  U-Boot seq=1 bytes used against the UEFI seq=0 path. This is model evidence,
  not hardware evidence.
- Remaining gaps are unchanged: predecessor exit still lacks a same-boot
  internal path/queue record, and AP-side global exclusion still lacks an
  XPU/SMMU/owner trace or platform guarantee for the physical FIFO. Keep
  `kPredecessorHandoffProven=false`, `kFirmwareGlobalExclusionProven=false`,
  R3 paused, and production disabled; do not clear indices, add RX intents as
  probes, resend SSR, or enable a VERSION/OPEN run.

### R2.17 strict record completeness and local-reset reachability (2026-12-29, offline)

`uefi-rpm-local-reset-reachability-audit-20261229.json` (SHA-256
`dcd1119da8d5502435da3b4f13a31936b907ccc776d795f26389bcbe17f4d1e5`) records
the follow-up:

- The replay model no longer treats an omitted observation as zero.
  `DynamicCleanupTrace()` is now a negative fixture (`missing_record_fields`),
  and a positive requires explicit top-level image/boot/session/FIFO/open/request
  fields, a four-index `IndexBaseline`, a `TxPublishRecord` tied to the
  baseline TX write index and xport free-space/64-byte-frame/wrap arithmetic,
  four ordered `0x5610` `IndexRead` records with strictly increasing ticks and
  matching identity, continuous `StabilityEvidence` spanning the scan through
  the EBS boundary with explicit endpoint snapshots, and one non-mixed source.
  Same-tick conflicts, local-reset provenance, unknown/mixed sources, sparse
  snapshots, reversed scans, defaults, and missing fields are rejected. The
  positive at R2.17 was renamed to `consistent_with_remote_reset_model`, still
  `model_only=true` with both authorization gates false and
  `reset_wait_consumed_rx=false`. R2.34 later tightened the same model to
  `consistent_with_apss_link_reset_model` and added the registration/reset-
  writer/post-zero-write guards recorded below.
- **xport+0x80 reachability**: `0x55ec` is installed once at xport+0x80 by
  `0x58e4/0x5970` inside driver-entry xport init `0x5698`; it zeros
  `0x778204`/`0x778900` and sets `xport+0x100=1`. No direct `bl 0x55ec` exists.
  The only indirect `[reg+0x80]` calls (`0x268c`, `0x26fc`) use
  `x24=[x20+0xa0]`, the core context allocated at `0x2b54`, not the xport
  object; `xport+0x80` is only non-null-checked at `0x2a8c` during transport
  registration. `0x5698` has one direct caller, DriverEntry `0x1484`; the EBS
  event created at `0x14b8` calls `0x1464 -> 0x4c18` and has no path to
  `0x5698`. This is static in-binary exclusion, not a runtime guarantee
  against corruption or a different image.
- **deferred flag lifetime**: `xport+0x100` has only `0x55ec` setting it
  (`0x5608`) and `0x5150` reading/clearing it (`0x5180/0x5194`) before calling
  `core_if+0`. If `0x55ec` is unreachable, normal traffic cannot set it; if an
  external caller reached it, the flag persists until a later poll and has no
  source/provenance bits. Probe initialization `0x57c0/0x5814` can still leave
  an initially all-zero state at EBS, which is local/initial and not remote
  reset; the replay now requires an explicit nonzero baseline.
- **Existing records**: no persistent UEFI field records `glink_open` early
  return, `0x4ec0` publication, or `0x5610` scan values. The existing
  A2b23/A2b30 serial captures contain XNU-side `CB-*` data, not GlinkDxe debug
  or wait records; GlinkDxe debug-print sites are not an independent captured
  trace. Existing samples therefore cannot distinguish open early return,
  real TX publication, or local zeroing.
- **Minimal discrimination**: open-failure needs path/open status around
  `0x4cf0/0x4d0c`; real publication needs TX write before/after, frame bytes,
  ring size/wrap and timing around `0x4ec0`; local probe zeroing needs an
  active same-boot baseline; remote reset needs the ordered `0x5610` scan plus
  continuous coverage through EBS bound to image/boot/session/FIFO. The
  minimum missing event remains inside reviewed GlinkDxe/xport or an external
  platform access trace; DxeCore callback entry/return alone cannot distinguish
  the cases and cannot supply either authorization gate.
- Host regression now has 23 tests (12 original plus 11 dynamic R2.17 cases):
  default/reversed scan rejected, missing baseline/publish/scan/stability
  rejected, sparse/incomplete coverage rejected, publish arithmetic and
  request-byte mismatch rejected, single TX-index wrap rejected unless all
  four are stably zero, same-tick conflict/local-reset/unknown/mixed source
  rejected, wrong FIFO/boot/attempt/image/callback rejected, early return/
  timeout/EBS failure rejected, and callback-return inference remains
  single-scan-only.
- No firmware/hardware action was performed: R3 remains paused, production
  gates remain false, and no index clear, RX intent, SSR resend, MMIO, image,
  or device operation was attempted.

### R2.18 GlinkDxe 0x2d14 log sink and source availability (2026-12-29, offline)

`uefi-rpm-glink-log-sink-audit-20261229.json` (SHA-256
`96e70f9226dbadd55f80c52148b24bf902f882ae551f99780fd78c5df50b1b91`) records
the sink audit:

- `0x2d14` is not a DebugLib/Console/ReportStatusCode call. It locks a stub
  lock, stores a 48-byte record into a static RAM ring at image RVA `0x9208`
  (128 entries, count at `0x9184`, lock pointer at `0x91f8`), wraps the count,
  and returns. The record holds first tag/string, line, class value `w2`,
  label string, component string, context pointer and numeric `w6`; `0x2d14`
  does not filter or branch on `w2`.
- No instruction in `GlinkDxe` reads the ring base `0x9208` or count `0x9184`;
  there is no export directory, protocol wrapper reference, variable, ADT
  record or Console/DebugPort call. The packaged FD contains `0x2d14` and its
  call sites, but the output is write-only internal memory and is lost when
  the image is reclaimed unless an external memory dump reads it.
- Cleanup-path calls are reachable during EBS:
  - `glink_open` `0x30f0` logs open/error status at `0x31c0`, `0x332c`,
    `0x3364`, `0x33d8` before returning to `0x4c18`; a recovered record
    could distinguish an open early-return status.
  - The pre-TX connected wait `0x3c68 -> 0x5150` logs poll indices and RX
    headers (`0x51ec`, `0x5214`, `0x5290`); these are not APSS TX publication.
  - `xport_send_cmd` `0x4da8` logs at `0x4e54` **before** the FIFO copy and
    `0x4ec0` publication, and at `0x4ef0` **after** the new TX write index is
    stored but before the `0x4bec` doorbell. Only the latter, if recovered,
    can indicate the publication point; the former is only a pre-send log.
  - `glink_txv` logs at `0x3618` after the transport loop with return status,
    but it does not identify the APSS cleanup payload. `0x3d20/0x5610` has no
    log at all.
- Existing source/build inventory: project/feed scans found no
  `glink_api.c`, `xport_rpm.c`, `xport_rpm_config.c`, `glink_core_if.c`, or
  `[Sources]` in `GlinkDxe.inf`; the feed only has the same prebuilt
  `GlinkDxe.efi` (`7937a8bb...`) in 186b2512 main/GPU and 563bfa6d. The INF is
  autogenerated from `UEFIReader`, and its `[Binaries.AARCH64]` has only
  depex/PE. No matching GLinkLib debug build exists. Android/Linux GLink
  sources are not UEFI GLinkLib and cannot be substituted for this FD.
- Because no reader/export exists, the current-FD logging branch cannot be
  used as an independent same-boot evidence source; the branch terminates at
  the private RAM ring. The single realistic follow-up is to obtain the exact
  reviewed GLinkLib/GlinkDxe build tree matching `7937a8bb...` and add a
  default-off passive consumer that copies only already-produced ring entries
  into a preallocated same-boot handoff record (with signature/repack review);
  alternatively an external UEFI memory-debug capture would be required. This
  could recover open status and the post-`0x4ec0` publication record, but it
  cannot prove remote reset, stable zero scans, or global AP FIFO exclusion.
- No device, firmware modification, MMIO, index clear, RX intent, SSR resend,
  image, or packaging was performed. R3 and production gates remain closed.

### R2.19 DxeCore 内读取 GlinkDxe ring 的可行性（2026-12-29，offline）

`uefi-rpm-dxecore-ring-capture-feasibility-audit-20261229.json`（SHA-256
`1a840695a1964a2e08bf0d75c96073b83f8ca6c68f9ba75fa306e8a557657dae`）记录了
DxeCore 在目标 EBS 回调前后保留现有 GlinkDxe 日志摘要的离线评估：

- **身份与生命周期在条件满足时可由 DxeCore 验证**：UEFI 2.10 第 9 章的
  `EFI_LOADED_IMAGE_PROTOCOL` 给出 `FilePath`、`ImageBase` 和 `ImageSize`，但不提供
  哈希或节表；`CoreLoadImageCommon` 可在加载时缓存指定 FV NameGuid
  `7942A7EB-B7D5-4E2E-B908-831E4DE55B58` 的身份。EBS 前必须在
  `ImageBase..ImageBase+0xc000` 范围内验证 PE 节表，确认回调 thunk `0x1464` /
  主体 `0x4c18` 都落在 `.text`，且 `ring=ImageBase+0x9208..+0xaa08` 与
  `count=ImageBase+0x9184` 落在已验证的 `.data`。运行时地址只能使用
  `ImageBase+RVA`；本二进制 `.data` 的 raw offset 恰好等于 RVA 只是文件布局巧合。
- **可观测窗口**：EDK2 `CoreDispatchEventNotifies` 在
  `Event->NotifyFunction(Event, Event->NotifyContext)` 前后可插入只读包装；
  `CoreExitBootServices` 在 `CoreTerminateMemoryMap` 后、清空 `gBS` 前通知 EBS
  组。回调期间原镜像 RAM 仍可读，但 EBS 返回后不再保证可读。因此只能从加载时
  已确认的身份/范围出发，在回调边界读取固定数值字段并复制到事先预留的缓冲；
  EBS 回调内零分配、不调用 Boot Services、不改协议，DarwinBoot 只读 DxeCore
  自己的交接副本，不能事后盲扫原镜像。
- **现有 ring 不能形成可靠增量**：`0x9184` 是模 128 的下一槽位索引，不是累计
  写计数；没有单调 sequence/generation、时间戳、TID 或记录 CRC。满 128 项即覆盖；
  前后相等无法区分 0 次与 128×k 次写入，差值很小也可能夹着整圈覆盖；writer 的
  stub lock `0x4a20/0x4a24` 也不足以证明无并发或重试。稀疏 before/after 快照最多
  在安静、未回绕的启动上碰到候选记录，不能当作完整证据。
- **即使取得干净增量也不能证明 APSS 清理**：`0x33d8` 的 line `0x3a9` / class 2
  可显示某次 `glink_open` 返回状态；`0x4e54` 是发布前头字，`0x4ef0` 是写入 TX
  write index 后、doorbell 前的数值，`0x3618` 是 `glink_txv` 返回状态。这些记录
  都不含 payload 长度、APSS 通道名、cleanup seq/version 或哈希，普通 TX_DATA 可
  共享同样 line/class/numeric 模式；`0x3d20/0x5610` 的 post-TX 等待完全没有日志。
  不得追随记录中的指针，只能使用已验证的 line/class/numeric 字段。
- **判断**：DxeCore-only 捕获的证据不足以排除 open 早退或可靠归属 APSS 发布，更
  不能证明远端 reset、稳定四索引全零、TZ/HYP 写者或全局 AP FIFO 独占。阻塞在
  producer 的日志 schema，而不是解析器；因此本轮未加入会制造“可升级模型”的
  主机解析器或测试，也不建议把该方案接入证据门。最小解阻需要 reviewed
  GlinkDxe/GLinkLib 源码或平台 trace，提供不回绕的单调 sequence/generation，并显式
  记录 APSS 请求标识（payload length 加 APSS channel/sequence/hash）或独立的
  per-boot 写入计数。即使补齐，该捕获也只能证明回调内 open/TX 事件，两个授权门
  仍保持 false：`kPredecessorHandoffProven=false`、
  `kFirmwareGlobalExclusionProven=false`，R3 暂停、production 关闭。

### R2.20 AP FIFO allocation table and TOC-count correction (2026-12-30, offline)

`tools/a540/evidence/20g81-a2b28-rpm-fifo-allocation-audit.json` (SHA-256
`7b2317c120ef57a75e0676c351eb28b54bf3442a45bde5d7233f017328199a35`) corrects
the earlier A2b28 interpretation:

- Linux and Lineage parse each RPM TOC record as `{id, offset, size}` for a FIFO
  resource, not a logical GLINK channel. `offset` points to the 8-byte index
  descriptor and `size` is data-FIFO capacity excluding those 8 bytes; therefore
  `0x6f8` occupies `0x700` bytes total. The old statement that `count=12`
  enumerates 12 logical channels is wrong and has been removed from the
  generator, evidence JSON, and A2B28/A2B27 explanations. `count=12` matches
  twelve FIFO resource entries: six bidirectional peer links, two FIFOs each.
  `rpm_requests` and `glink_ssr` are OPEN-negotiated channels over the APSS pair.
- The 200908 `rpm.mbn` candidate (SHA-256 `3d4a3ba923abdededda71375a3ae3a272ec4e06a4c63ac0a54c83bfdd59cf044`)
  contains a referenced six-record link table at image RVA `0x1fd10` and a
  12-record FIFO allocation table at RVA `0x1fdb8`; the pointer pair at file
  offset `0x38d20` references both. Parsing validates links `apss`, `mpss`,
  `lpass`, `dsps`, `tz`, `spss`; twelve unique paired IDs; host IDs
  `0,1,2,3,7,8`; and size `0x6f8` for every FIFO. All twelve little-endian
  occurrences of `0x6f8` in the candidate are exactly these size fields.
- The static allocation table has no byte offsets. The capacity sum
  `12 * 0x700 = 0x5400` fits before the TOC at `0x6f00` (headroom `0x1b00`),
  but placement and overlap for the five non-APSS pairs cannot be verified.
  A2b23 confirms only live `count=12` and the APSS pair `tx=0x200/rx=0x900`.
  At R2.20 only one extracted RPM candidate had been parsed; R2.21 adds the
  201203 OTA candidate and compares both tables below.
- Existing supported read-only Android interfaces do not expose the RPM msgram
  TOC for a full live dump. Even a full live TOC would only confirm runtime
  entries/offsets; it would not identify writers of `0x778204`/`0x778900`, prove
  predecessor exit, or establish global AP FIFO exclusivity. No new probe was
  requested. `kPredecessorHandoffProven=false`,
  `kFirmwareGlobalExclusionProven=false`, R3 paused, production disabled.

### R2.21 TZ client pair and 201203 OTA cross-check (2026-12-30, offline)

`tools/a540/evidence/20g81-a2b28-rpm-fifo-allocation-audit.json` is updated to
SHA-256 `f138c94510b14606a9bef94fdbb5483460e4dbffffa40e066185e3fa53db7334`.

- APSS client configuration is consistent at grade A: `ap2r=0x61703272` and
  `r2ap=0x72326170` match the RPM server allocation table, the Linux/Lineage
  `glink_smem_native_xprt.c` constants and the A2b23 live `tx=0x200/rx=0x900`
  pair.
- TZ is grade B static-consistent, not runtime-proven: both the 200908 OPS and
  201203 OTA `tz.mbn` contain `tz2r=0x747a3272` at file offset `0xea6a8` and
  `r2tz=0x7232747a` at `0xea6ac` in the same structured static record context
  (`0xea690..0xea6d0`, SHA-256
  `f2952da5530346fb03dbff77eca135b4616f19feb1002b1004a46495b760a396`), with
  inline `RPM`, pointer to `rpm`, and nearby `RPM->TZ IPC Int`. Neither TZ
  image contains `ap2r`/`r2ap`; that absence is not proof of exclusivity. The
  static record does not prove that the `rpm_requests` code path binds to
  `tz2r`/`r2tz` at runtime.
- `mpss`, `lpass`, `dsps` are grade B static-consistent, not runtime-proven:
  the 201203 OTA `firmware-update/NON-HLOS.bin` (SHA-256
  `75ff67a0...b8cb732d`) FAT walk over 410 files finds paired client records
  `/IMAGE/MODEM.B06` (`mp2r/r2mp` at `0xc/0x10`), `/IMAGE/ADSP.B05`
  (`ad2r/r2ad` at `0x14ce64/0x14ce68`) and `/IMAGE/SLPI_V1.B04` plus
  `SLPI_V2.B04` (`sc2r/r2sc` at `0xdfd04/0xdfd08`). `spss` remains grade C
  server-allocation-only; no SPSS client record was found. The client records
  match the RPM table but do not prove runtime binding.
- 201203 OTA `OnePlus5Hydrogen_23_OTA_065_all_2012030353_f743fd2428a00.zip`
  (2,583,359,039 B, independently verified SHA-256
  `6ed7a0c53dbbd804e68b7de64faaa5d4f2fb75585b905303cc7b5df1b4a45acd`) contains
  `firmware-update/rpm.mbn` SHA-256
  `97500e52a29c2f438f6880afdea2519e0f18bd5530790e22a2eb7fe400f11bdb` and
  `firmware-update/tz.mbn` SHA-256
  `ceea2a0ace5bb80b4791fca74fd4bd24cf4b569a1d6742fa42c3271d2612cc54`.
  Both whole-image hashes differ from 200908 OPS, but the RPM link/FIFO tables
  (`d520f0d8...` / `65017a54...`) and TZ pair context are byte-identical across
  the two candidates. The visible version markers are identical (`RPM.BF.1.7-00128`,
  `TZ.BF.4.0.6-00157`), so version strings cannot distinguish the candidates.
- Exact live RPM/TZ partition identity remains unknown: live userspace
  fingerprint `2009080001` is not an RPM body hash, and the running kernel build
  matching the 201203 OTA boot reference is not a firmware partition hash. No
  supported read-only Android interface exposes a per-partition full hash that
  distinguishes these same-version candidates. No phone/probe operation was
  requested.
- Both authorization gates remain false: `kPredecessorHandoffProven=false`,
  `kFirmwareGlobalExclusionProven=false`, R3 paused, production disabled.
  A single next step that could change the decision is a same-boot writer/access
  record for `0x778204`/`0x778900` or a signed predecessor-release/handoff
  record; a full live TOC dump or candidate hash alone cannot change the gate.

### R2.22 RPM peer diagnostics and reset/link-down evidence assessment (2026-12-30, offline)

`tools/rpm-trace-probe/rpm-peer-diagnostics-audit-20261230.json` (SHA-256
`ae4ac7facd6789f9f05846160782046168a8f2d27bcc0daf7ca6fc43d94c482b`) records the
offline assessment of RPM-originated diagnostic surfaces:

- **Config/DTB confirms the interface exists in this kernel/board image**:
  live `proc_config.gz` (raw SHA-256 `683da4a4...9854dce`, matching both the
  200908 OPS and 201203 OTA embedded config) has `CONFIG_MSM_RPM_LOG=y`,
  `CONFIG_MSM_RPM_STATS_LOG=y`, `CONFIG_MSM_RPM_SMD=y`,
  `CONFIG_MSM_RPM_RBCPR_STATS_V2_LOG=y` and `CONFIG_DEBUG_FS=y`. PVT1 DTB has
  enabled `qcom,rpm-log@200000` (with the expected ULog header properties),
  `qcom,rpm-master-stats@778150`, `qcom,rpm-stats@200000`,
  `qcom,rpm-rail-stats@200000` and `qcom,system-stats`; no
  `qcom,rpmrbcpr-stats` node is present.
- **`/sys/kernel/debug/rpm_log` is read-only but not decoded event evidence**:
  Q10 and Lineage `rpm_log.c` expose `rpm_log` as `S_IRUGO`, with no write-fops
  or MMIO writes and no clearing. It copies the RPM ULog circular buffer into
  a per-reader allocation and prints each payload as raw
  `- 0xXX, 0xXX, ...` hex bytes. There is no documented event/peer/boot
  decoder in either tree. `rpm_master_stats`/`rpm_stats`/`system_stats`/
  `rpm_rail_stats` are per-master or sleep/rail statistics, not sequenced
  event logs. `/sys/kernel/debug/rpm_send_msg/message` is write-only and sends
  an RPM request, so it is explicitly excluded.
- **No same-boot handoff evidence**: `rpm_log` is an Android-kernel surface;
  it is not copied to an ADT/DarwinBoot/XNU handoff record. A historical
  `4.4.153-blu_spark-CUSTOM` ramoops contains `msm_rpm_log_probe: OK`
  (line 617), but that is not the current boot and provides no payload. Saved
  B3c debugfs evidence contains none of `rpm_log`, `rpm_master_stats` or
  `rpm_stats`. Another Android boot's RPM log/master stats cannot prove XNU's
  same-boot handoff, and empty output cannot prove absence of a reset or
  exclusivity.
- **Decision**: stop the peer-diagnostic branch at the field boundary. The
  optional read-only surface check (if the user later chooses to inspect it) is
  `timeout 2 dd if=/sys/kernel/debug/rpm_log bs=4096 count=1 2>/dev/null`;
  expected output is zero or more raw hex lines, and permission failure,
  timeout/empty output, or undecodable raw bytes are stop conditions. It is not
  recommended as authorization evidence and no device operation was performed.
- **Main-line engineering gap (non-authorization item)**: Native W1 diagnostic
  send/poll still calls `w1RpmOwnerSession.sendFrame`/`pollOne` directly;
  `gRpmSharedEntry` is bound only in the isolated A2b24 handshake path, and
  `RpmSharedEntry::submitV0WithPolicy` requires `resourceSubmitEnabled`. The
  shared wire-ID/ledger/ACK-dispatch path is therefore not exercised by the
  real Native W1 flow. A concrete next item is to add a non-production
  `W1Diagnostic` policy/role in `RpmSharedEntry` and host-test the real Native
  adapter without enabling resource submission or production.
- Both gates remain false; R3 is paused and production is disabled. No phone,
  MMIO, firmware, boot, packaging or RPM/SSR/SCM action was performed.

### R2.23 W1 receive-side shared reply judgement and strict ACK regression (2026-12-30, mainline code change)

The receive-side W1 path now uses the same strict v0 reply contract as the
shared owner path:

- `drivers/CheeseburgerInput/CheeseburgerRpmV0Core.h` provides
  `judgeRpmV0Reply(words, bytes, expected_id)`, built directly on the strict
  `parseRpmV0Reply`. It returns validity, matched expected id, remote-error,
  message id, and error text.
- `NativeCheeseburgerInput.cpp::w1RpmParseAnswer` delegates to that helper and
  removes the old lenient length clamp/duplicate `msg#`/`err` parser. It checks
  valid response, matched id, and remote error; malformed or unmatched replies
  cannot make a W1 vote succeed. The shared `RpmReply.error_text` capacity was
  enlarged to 40 bytes so legal longer error text is retained while preserving
  the historical 23-character `resource does not exist` message exactly.
- The existing owner chain was verified end-to-end: mailbox frame ingestion
  classifies complete replies with the same strict parser; malformed payload
  with a valid `msg#` followed by a corrupted item is rejected and quarantined
  before `receiveReply`, does not queue a reply, and does not commit RX tail.
  A valid 20-byte ACK, a wrong/late valid id, and a valid remote-error reply
  were tested through mailbox -> `receiveReply` -> shared judgement -> W1
  decision. Wrong/late ids are ignored for success and the next expected id can
  still match; duplicate ids, truncation, bad frames, and valid-then-corrupt
  payloads cannot misreport success or advance a vote. A second poll after a
  rejected malformed frame is stopped with no duplicate RX-tail commit.
- No TX request bytes, wire IDs, send ordering, W1 authorization, power
  behavior, A2b24 handshake isolation, production gate, R3, firmware, or device
  state was changed. The shared `RpmSharedEntry` wire-id/ledger path is **not**
  wired into W1 TX: its `submitV0WithPolicy` still requires
  `resourceSubmitEnabled`, and no non-production W1 submit role was added.
  Reusing that ledger safely remains the next design/authorization boundary and
  must preserve W1/Production mutual exclusion rather than opening a bypass.
- Remaining risks: the W1 path still owns its fixed diagnostic request ids and
  does not consume the shared ledger; a valid reply with a wrong id is consumed
  and ignored rather than `receiveReply` failing, which is documented behavior;
  malformed frames stop/quarantine the owner session and are not retried.
- Host regressions added in `tests/macos/cheeseburger_rpm_v0_core.cpp` and
  `tests/macos/cheeseburger_rpm_owner_session_core.cpp`; source/build checks in
  `tests/build/test_cheeseburger_input.py`. Final synchronized validation is
  recorded in `PROGRESS.md` and the RPM plan.

### R2.24 W1 legacy wire-id and non-production correlation (2026-12-31, mainline code change)

The raw W1 probes keep their existing on-wire message ids 1..9 and exact
14-word request bytes. The public production contract remains unchanged:
`isValidWireMessageId(1)` is still false and the generic `RpmV0WireIdAllocator`
still starts at 2 and rejects `reserveFresh(1)`.

`drivers/CheeseburgerInput/CheeseburgerRpmW1CorrelationCore.h` adds a
non-production `RpmW1RequestCorrelator` used only by Native W1 diagnostics:

- Maintains a bidirectional record mapping each legacy on-wire id (1..9) to a
  private ledger key starting at `0x80000000`. The private key is used only in
  the existing `RpmV0WireLedger` slot/reply/retire state; it is never emitted on
  the wire. The legacy id remains the only value written in the request and
  matched in replies.
- Reuses the existing `RpmV0WireLedger` pure state logic for ledger capacity,
  duplicate-key and reply-seen/retire handling; it does not call the production
  `submitV0WithPolicy`/`resourceSubmitEnabled` path and adds no new submit role.
- Accepts only the W1 diagnostic owner role and exact owner session/generation.
  Binding remaps (monotonic `binding_epoch`) are accepted because Native W1
  binds separately for each send and poll; a changed owner generation/session,
  role conflict, or regressed binding epoch is rejected without matching.
- Enforces at most one unresolved W1 request at a time and forbids reusing a
  legacy id in the same correlator/boot. With no generation field in the wire
  reply, reuse would be indistinguishable from a late duplicate and is refused
  rather than guessed.
- Distinguishes send refusal, uncertain send, timeout/abort, wrong/old id,
  valid ACK, valid NACK, duplicate reply, cross-owner reply and role conflict.
  Send refusal resolves as unpublished; uncertain send and timeout remain
  unresolved and block the next request/vote. A late reply for a timed-out or
  retired id can never complete a following vote.

`NativeCheeseburgerInput.cpp` now routes `w1RpmRequest` and `w1RpmKvpRequest`
through the existing `w1RpmTxAppend` send path with begin/publish/refusal
bookkeeping, and `w1RpmParseAnswer` uses `observeReplyExpected` before updating
the existing answered/matched/error flags. It does not add a second RX reader,
change TX permission or IRQ ordering, change power/clock policy, or enable
production/R3. `tests/macos/cheeseburger_rpm_w1_correlation_core.cpp` sends the
exact W1 request/CX/vote frames for legacy ids 1..9 through the real owner
mailbox with repeated bind/unbind epochs, verifies ID=1 ACK and error replies,
and covers refusal, uncertain send, timeout, wrong/old/duplicate ids, owner and
role conflicts, and disconnected zero-I/O behavior. This is host modeling and
does not prove any same-boot XNU AP FIFO ownership.

### R2.25 restricted W1 send entry and actual RpmTxResult judgement (2026-12-31, mainline code change)

R2.24 left a real boundary gap: Native `w1RpmSendCorrelatedRequest` took
`msgId` and `words` separately, so the correlator began on the former while
the session actually sent the latter, and the code inferred uncertainty from
the legacy numeric `legacy_code` 2/4.  R2.25 closes that boundary without
merging the W1 and production ID/ledger namespaces or enabling production
submission:

- `drivers/CheeseburgerInput/CheeseburgerRpmW1SendCore.h` adds the restricted
  entry `sendW1ProbeRequest(...)`.  It accepts only the exact 14-word W1 probe
  frames already emitted by Native: 56 bytes, GLINK TX_DATA lcid=1/cmd=9,
  `msg_size=40`, RPM magic/`request_len=32`, one 4-byte KVP, and an allowlist
  matching the existing w1RpmRequest, vote/rwcx/rwmx, swen and proxy-clock
  requests (legacy wire IDs 1..9).  The expected message ID is checked against
  `words[6]` and the accepted probe row before registration or any I/O.
- The entry reuses the existing single `RpmSessionSlot`,
  `RpmOwnerSessionCore`, `RpmDiagnosticSessionScope` and
  `RpmW1RequestCorrelator`.  It requires the legacy untokenized W1Diagnostic
  lease, rechecks role/session/owner-generation/binding-epoch after bind and
  immediately before the first write, and rejects exclusive W1 grants,
  Production/ProductionHandshake roles, pre-existing bindings and zero-I/O
  revocation with no registration or backend write/IRQ.
- It passes the actual `RpmTxResult` from `session.sendFrame`, not just the
  legacy numeric code.  `txPublished()` and `txHeadPossiblyPublished()` from
  the shared ring core distinguish `Published`, `PossiblyPublished`
  (publish-readback unknown or IRQ failure), `PublishedUncorrelated` (frame
  published but authority/identity/correlation failed) and clean `Unpublished`
  (write verification failed before head publication).  Uncertain or
  published-but-uncorrelated records remain unresolved and block the next vote;
  they are never reported as safe to retry.  The single RX consumer and W1
  correlation state are unchanged.
- Native `w1RpmSendCorrelatedRequest` now delegates to this entry with the
  existing `W1RpmRingIo`/`w1RpmMakeOps` role-checked write/IRQ gate.  VERSION/
  OPEN control frames still use the original `w1RpmTxAppend` path; production
  `RpmSharedEntry::submitV0WithPolicy`/`resourceSubmitEnabled`, production wire
  IDs/ledger and `isValidWireMessageId(1)` are untouched.
- `tests/macos/cheeseburger_rpm_w1_send_core.cpp` exercises the same wrapper as
  Native with a fake role-checked backend: valid 14-word frames for IDs 1..9,
  exact transmitted words, ID/frame mismatch, truncation, wrong GLK channel/
  command and RPM header, unsupported probe, no-role/exclusive-grant/
  Production-role conflict, pre-existing bind, revocation before first write
  (zero backend writes/IRQ), IRQ failure, publish-readback unknown, known
  unpublished write-verify failure, post-publish revocation
  (`PublishedUncorrelated`) and zero change to the production allocator/ledger.
- Conclusion: no further W1/production merge is justified.  The safe common
  surface is the pure frame/result validation and session/ledger state already
  shared through explicit headers; connecting W1 to the production submission
  entry would require widening authority and was deliberately not done.

### R2.33 保留 A 驱动、UFS+CPU 验包与 EBS 交接证据边界（2026-12-30，offline）

审计结果文件：`uefi-rpm-r233-audit-20261230.json`（SHA-256 `4362de07b1be7e97c304bc53276b233b7b0809b28b11ce89fa27c007edbbe987`）。

- **R2.33a 固定 A 与验包**：新增独立 `scripts/cheeseburger_ufs_cpu_desktop_verify.py`，只用于显式 UFS+CPU 桌面 profile；它从最终 boot payload 的 `EFI/UniXNU/unixnu.toml` 读取唯一 XNU args，逐项要求 `cufsroot=1`、`offline-scaler-cpu=1` 各出现一次，拒绝缺失、重复、冲突、嵌入式 NUL、非 ASCII 和含 NUL 超过 1024 B。通用 `command_line.validate_entries` 与 `board.toml` 均未改。
  - Windows/Mac 新增回归均 9/9；相关 `bt_diag_verify` 15/15、`cheeseburger_target` 25/25、`firmware_boot_image_preflight` 7/7。
  - 对实际镜像：旧 R2.32 A `e05b3ad3...` 被拒绝（957 B 含 NUL，缺两参数）；R2.32a A `d363ff96...` 与 B `e1f56f0b...` 均通过（989 B 含 NUL）。报告：`img/ab-runs/r233-uefi-rpm-handoff-audit-20261230/reports/verify-r232-old-A.json`、`verify-r232a-A.json`、`verify-r232a-B.json`。
- **R2.33b 模块与调度核对**：最终 A FD `d5b4390f...`、B FD `d805d900...`；与实际 FD 逐字节匹配的 PE 哈希为 DxeCore `0d29db8c...`、GlinkDxe `7937a8bb...`、NpaDxe `c5b1549f...`、ClockDxe `b4020fc7...`、PmicDxe `16c72276...`、SPMI `910bb5fc...`、SdccDxe `2c9bfdd5...`、SPI `1abe9111...`。A 内嵌 PE 偏移分别为 DxeCore 0x40c、GlinkDxe 0x13dc64、NpaDxe 0x15dcdc、ClockDxe 0x178d34、PmicDxe 0x1deeb4（均按 decompressed DXE blob 计）；B 两目标模块消失，其余共同模块内容不变。APRIORI 顺序：Glink 31 → Npa 33 → Clock 34 → UFS 35 → DALTLMM 36 → SPMI 37 → Sdcc 38 → Pmic 39 → SPI 40；UsbConfig 51。
  - **PmicDxe 的 B 缺失路径（高置信度）**：Entry `0x15a8` → `0x1628 bl 0x136c8` → `0x13744 bl 0x13a28` → `0x13b44 bl 0x15e54`（void NPA wrapper）→ `0x13b50 bl 0x15bc8`。`0x15bc8` 通过 `gBS+0x140`（LocateProtocol，固定 `EFI_BOOT_SERVICES` 布局）查 NPA GUID `79D6C870-725E-489E-A0A1-27E7A5D0CB35`；缺失时走 `0x15c20` 可选日志并 `0x15c4c ldr x0,[sp]` 返回预置 0。调用者 `0x13b54 cbz x0,0x13f10` 进入 `0x13f10`，随后 `0x13f5c b 0x13f5c` 自环，无超时/恢复。照片中 SPMI、Sdcc、PmicDxe 已加载而 PmicDxe 后无下一驱动，和该路径一致；缺少直接指令跟踪，故“照片精确停在此 PC”仍是推断而非实测。
  - **ClockDxe**：NPA wrappers `0x9690/0x9758/0x97f8/0x9888/0x9930/0x99e8` 均从 `gBS+0x140` 查同一 NPA GUID；缺失时返回 0/void、跳过 vtable，调用点不立即自环。其首次静态 NPA 路径是 Clock protocol 接口 `0x16110` 的 `+0xA0` 槽（`0x161b0`）→ `0x1a68` → `0x1ac8 b 0x1cf4` → `0x1f00 bl 0x7ac8`；`0x7ac8` 枚举 12 个 `/clk/*` 资源（qdss、dcvs.ena、cnoc_periph、snoc、cnoc、bimc、ipa、ce1、agr1、agr2、pmem、mmnoc_axi）并在 `0x7d24/3c/54/7c/90` 调 wrappers。Clock 驱动入口本身只安装协议；SdccDxe 在 `0x11228` 查 Clock 协议并在 `0x112fc/0x11318` 调其 `+0x08` 方法，UsbConfigDxe 在 `0x6df8` 查同一协议（后置，APRIORI 51）。B 已继续加载到 Pmic，说明 Clock 未在 Pmic 之前形成同样的致命停滞。
- **R2.33c 正常 A 的 EBS 退出路径**：当前 DxeCore PE `0d29db8c...` 与 R2.31b 构建输出精确匹配；map 符号仍为 `CoreExitBootServices 0x2bc0`、`CoreTerminateMemoryMap 0xc3a0`、`CoreCreateEventEx 0x40f0`、`CoreDispatchEventNotifies 0x4130`、`CoreNotifyEvent 0x42b0`、`CoreNotifySignalList 0x4360`、`CoreSignalEvent 0x4490`。源码顺序（`DxeMain.c:759-804`、`Event.c:152-257,312-334,486-493`、`Tpl.c:95-134`）：BeforeExit 组 → 关 timer → `CoreTerminateMemoryMap`（失败则 signal failure 并返回，不进入 EBS 组）→ 成功置 `gMemoryMapTerminated` → signal `gEfiEventExitBootServicesGuid`。信号事件在 `CoreCreateEventInternal` 以 `InsertHeadList(&gEventSignalQueue)` 头插，`CoreNotifySignalList` 按链表前向入 `gEventQueue[TPL]` 尾部，`CoreDispatchEventNotifies` 逐项调用并把返回 void 丢弃；同为 TPL 8 时预期按注册逆序执行。
  - `GlinkDxe` 入口 `0x1468` 在 `0x14b8` 以 TPL 8（`0x200` signal type）注册回调 thunk `0x1464 -> 0x4c18`，事件组 `0x9020 = 27ABF055-B1B8-4C26-8048-748F37BAA2DF`；`0x4c18` 构造 48 B `GLINK_SSR_DO_CLEANUP("apss")`，`0x4cec` `glink_open` 非零即提前返回 `0x4d34`；状态等待 `0x4cf4..0x4d08` 无超时；`0x4d0c..0x4d20` `glink_txv` 非零死循环重试；随后 `0x4d28..0x4d30` 循环调用 `0x3d20`。`0x3d20` 调用 transport+0x98（RPM xport 的 `0x5610`，检查 xport+0xc0/+0xc8 四 u32 是否全零），仅在低字节为 0 时继续，即最终退出只表示**一次四索引全零采样**，不解析 `cleanup_done`、无 deadline/错误记录、也不 `glink_close`。
  - `NpaDxe` 入口 `0x15e0` 在 `0x1624` 以 TPL 8 注册回调 `0x1548`，同组 GUID 位于 `0x18020`（同为 `27ABF055-B1B8-4C26-8048-748F37BAA2DF`）；`0x1548` 先 `0x1550 bl 0xddc0`，它经 `0x10884` LocateProtocol Glink GUID `3BFCF64D-00CD-41CB-BEA5-A76C3A243DED` 并调用 Glink protocol `+0x20`（接口 `0x9090` 的 `0x15b8` → `0x33e4 glink_close`），随后 `0x1590 br gBS+0x150` 卸载 `(NPA GUID,0x180f0)` 与 `(276732AB...,0x182a0)` 两组接口。回调不检查 `glink_close` 返回，不等待 `rpm_mq` 排空、不查匹配 barrier/ACK；`glink_close` 内只有一次 transport 间接调用，没有 close-ack 等待循环。
  - **顺序与边界**：按 APRIORI 与创建顺序，预期 NpaDxe 回调先于 GlinkDxe 回调；实际注册/回调顺序未由现有固件记录，且 `CoreDispatchEventNotifies` 丢弃回调返回值。关闭/清理后 Glink 传输对象及可能 IRQ/poll、其他 GLINK 通道、平台 TZ/HYP 写者均未由回调排除；A2b.23 的 `glink_ssr OPEN` 或四索引静止不能替代交接证明。
- **三项证据缺口（仍全部未知）**：
  1. `APSS reset completed`：R2.33 当时把匹配 `cleanup_done(version,response,seq,source)` 列作候选；R2.34 复核已证明同名 APSS 自清理分支不发送回复。这里不能把“无 cleanup_done”本身当作失败或缺口，应改为核对同启动的链路复位证据；本地关闭/全零仍不等于远端 reset。
  2. `predecessor exit completed`：无同启动记录表明所有前级使用者已退出/排空并把 AP FIFO 移交；EBS 返回或回调返回本身不够。
  3. `AP FIFO global exclusion`：无 AP FIFO 单一写者/XPU/平台 owner 记录；TOC 仅区分 FIFO，不说明运行时还有谁写同一 FIFO。
- **首选验证方案（R2.34 修订）**：在拿到与实际二进制匹配的 reviewed GlinkDxe/GLinkLib/NpaDxe 源码前，不制作新的实机镜像。APSS 自清理不要求 `cleanup_done`；若取得源码，只在 A 驱动/供电不变的前提下预分配记录 boot nonce/session、配置选择结果、目标注册与否、open 结果、TX 发布前后值、按序四索引读值、复位写者/后续写入、NPA `rpm_mq` drain 与 `glink_close` 结果、`glink_txv` 结果、EBS 回调顺序；EBS 后由 DarwinBoot 复制到 ADT 占位。该记录最多证明本地路径和链路复位形状，仍不能单独证明前级退出或 AP FIFO 全局独占。DxeCore-only 包装器最多记录回调进出/定位，不能作为 R3 授权证据。R3 与 production 保持关闭。


### R2.34 APSS 自清理不等待 CLEANUP_DONE；候选固件与验收逻辑复核（2026-12-30，offline）

证据文件：`uefi-rpm-r234-cleanup-audit-20261230.json`。复核输入保留在 `img/ab-runs/r234-apss-review-inputs-20261230/`，本轮输出在 `img/ab-runs/r234-apss-cleanup-audit-20261230/`。

- **候选身份与边界**：OPS 200908 的 `rpm.mbn` SHA-256 `3d4a3ba923abdededda71375a3ae3a272ec4e06a4c63ac0a54c83bfdd59cf044`，OTA 201203 的 `firmware-update/rpm.mbn` SHA-256 `97500e52a29c2f438f6880afdea2519e0f18bd5530790e22a2eb7fe400f11bdb`。两者都是 233668 B ELF32 ARM。代码区 `0x36b0..0x384c` SHA-256 均为 `2ba5e75d…`；`0x46ce..0x4706` 复位回调均为 `f169107a…`。这只能定位到两个候选包，不能证明手机当前运行哪一个。
- **配置从哪来**：`0x36b0` 用路径 `/dev/core/mproc/glink/ssr` 和属性 `config` 经 `0x1864/0x1894` 访问 DAL 配置；`0x36fc` 将返回记录的 `+4/+8/+0xc` 名复制到运行时描述符。两候选的静态配置链均为 `0x9dca4 -> 0x9dd34 (0x18c B) -> 0x1fce8`；记录字段是 `rpm / apss / glink_ssr / RPM`，且 `0x1fce8` 全镜像只被引用一次。离线回放以该静态首子记录作输入；**运行设备 DAL 最终选择什么仍是 unknown**，不能把包内候选当实机观测。
- **APSS 自清理实际分支**：`0x37d4` 先要求消息至少 20 B，`0x37d8` 要求命令字段为 0；`0x3cd4` 解析目标名，`0x363c` 按目标索引扫描注册对象。已知目标且有注册对象时进入 `0x3e18`，其 `+0x40` 回调在初始化时由 `0x424c` 装入 `0x46cf`，即 `0x46ce`：该函数依次向对象 `+0x60`/`+0x64` 的描述符写 `+4,+0,+0x104,+0x100` 四个 0，并置对象 `+0x88=1`。`0x44ae` 的接收循环读到该字节后会跳开普通读指针回写。
- **回复与非目标行为**：回调结束后 `0x37fa` 比较消息目标与配置 `+4`（`apss`）；相等时 `0x37fe -> 0x3834` 直接释放返回，**不构造也不发送 12 B 回复**。所以 APSS 自清理不能以 `cleanup_done` 为成功条件。已知非同名目标（如 `mpss`）即使先执行同一目标对象的 `0x46ce` 清零，随后比较不等，会在 `0x381a..0x3830` 准备 12 B `[version=0,response=1,seq]` 并到达 `0x3864` 调用点；R2.35 更正：R2.34 原报告把这里写成“response_send_called”过强，实际只证明到达调用点，未执行发送，更不证明对端收到。APSS 无注册对象时不进入 `0x3e18/0x46ce`，但最终同样不发送回复；非零命令、短消息在注册/清零前返回。未知目标在空闲链表为空时进入 `0x78` 断言路径；R2.35 发现有可分配 12 B 节点时会到达 `0x3830` 调用点，均无四索引清零。
- **可复现主机结果**（两个候选各 7 例，逐例相同；`scripts/cheeseburger_rpm_cleanup_audit.py`，测试 `tests/build/test_cheeseburger_rpm_cleanup_audit.py`）：

  | case | 清零 | 发送回复 | 终点 |
  |---|---:|---:|---|
  | apss seq0/seq7 + registered | 4 次（目标 0） | 否 | `returned_without_response` |
  | mpss seq7 + registered | 4 次（目标 1） | 是，12 B `[0,1,7]` | `response_send_called` |
  | apss seq0 + unregistered | 0 | 否 | `returned_without_response` |
  | apss seq7 + command!=0 | 0 | 否 | `returned_without_response` |
  | apss seq7 + 16 B short message | 0 | 否 | `returned_without_response` |
  | unknown target seq7 | 0 | 否 | `binary_assert_0x78` |

- **验收逻辑修订**：`scripts/cheeseburger_uefi_glink_replay.py` 的 `replay_dynamic_cleanup` 现在除原基线/TX 发布/四读时序/连续稳定性/EBS 外，还强制 `selected_channel=glink_ssr`、`registered_target=true`、明确 `reset_writer=rpm-cleanup-handler-0x46ce`，并拒绝零扫描后的任何 `IndexWriteRecord`。正例结果改名为 `consistent_with_apss_link_reset_model`，明确 `self_target_reply_expected=false`、`cleanup_done_required=false`、`npa_drain_proven=false`、`production_allowed=false`；无注册、无写者、误通道、初始全零、发送未发布、混合采样、跨启动、清零后再写均不能成功。重放器针对性回归 25/25；候选固件审计脚本 5/5（Windows；Mac 具备同一资产与 Unicorn/Capstone 时同测）。
- **R2.34d 判断**：现有 A 只有已加载的 GlinkDxe/NpaDxe 二进制，没有可与 0x33d8/0x4ef0 日志关联的同启动消费者；DxeCore 回调包装只能看到 void 回调进出，无法区分 `glink_open` 早退、0x4ec0 发布、0x5610 四读；更看不到 RPM 侧 `0x46ce` 写者、前级最后访问或 XNU 首次接管。因此**不要基于现有材料再打同类回调/全零探针**。下一项首选外部输入是：在获授权的同一次启动中，取得可归属到 APSS `glink_ssr` 的 RPM 侧复位写事件（或同等权威的链路复位完成记录），并与 UEFI 请求发布、NPA drain 与 XNU 首次访问按 boot/session/request id 对齐；仅有 Glink/NPA 源码可帮助制作本地记录，但仍不能代替对端与前级/独占证据。R3/production 保持关闭。


### R2.35 时间顺序、复位写绑定与同启动取证边界（2026-12-30，offline）

证据文件：`uefi-rpm-r235-cleanup-audit-20261230.json`（SHA-256 `1a12a39279f190a8f3314588da02457b09253cb3eaac08792f7b664463932fac`）与 `uefi-rpm-r235-evidence-audit-20261230.json`（SHA-256 `46f89752737aa3d4550a4a08c27080f558f3e4d6e48dba8636fe9ee2624b7ed2`）。R2.34 原始报告保持不变，本轮另出更正；输入和输出均在本地、无设备操作。

- **R2.35a 时间顺序**：先复现 `ebs_end_tick=0.5/1.5/5/11` 均误通过。`DynamicCleanupTrace` 现要求有效的非负有限 `callback_start_tick`、`callback_end_tick`、`ebs_end_tick`、baseline/publish/scan/stability/reset-write 时标，并按同一时钟检查 `callback_start <= baseline <= publish_before < publish_after`，随后 `publish_after < reset_write_0..3 < scan_0 < ... < scan_3 < callback_end < ebs_success`；`stability` 必须从首读前覆盖到 EBS 后且时间端点一致。0.5/1.5/5/11 均被 `ebs_before_reset_scan_complete` 拒绝，20 通过，21 被 `stability_not_through_ebs` 拒绝。非有限/负值被 `invalid_timestamp` 拒绝；排序无法由时标判定的同刻事件必须带 `EventOrderEvidence`（同一 boot/attempt/session/request），否则 `same_tick_ambiguous` 拒绝；反序为 `event_order_invalid`。
- **R2.35b 复位写与未知目标**：`reset_writes` 与 `post_zero_writes` 分开。每次清零写都带 boot、EBS attempt、session、request、target name/object、FIFO、source、writer、descriptor role/base、relative offset、实际 address、sequence 与 tick；`IndexDescriptorLayout` 提供每个目标对象的两组描述符基址。四次写必须恰好为 `tx_write_index(+4), tx_read_index(+0), rx_write_index(+4), rx_read_index(+0)`，值均为 0，归属同一目标对象/RPM `0x46ce`，且在发布之后、首读之前；仅 `reset_writer` 字符串、缺写、少写、错请求/对象/地址、非零值、乱序、清零后写入 EBS 前、混合来源/记录类别均拒绝。正例仍只输出 `consistent_with_apss_link_reset_model` 和 `model_only=true`，不开放生产。
  - 两候选的 `unknown_target_seq7` 在空闲链表为空时均走 `0x78` 断言路径（无清零）；在模拟 `[0x90874]=0xa6000` 且 `[0xa6000]=(0,12)` 后均到达 `0x3830`，目标索引 `-1`、12 B 内容 `[0,1,7]`，无复位写。其余六个案例在两内存条件下语义一致。报告明确区分“到达调用点”与“发送完成/对端收到”：所有案例 `send_completed=false`、`peer_received=false`。
- **R2.35c 候选与手机对应**：OPS 200908 包内 `rpm.mbn` 文件 SHA-256 `3d4a3ba9…`，4 KiB 填充摘要 `09c60b27…` 与 `settings.xml` 的 `rpm`/`rpmbak` 项一致，版本串 `RPM.BF.1.7-00128`；OTA 201203 包内 `firmware-update/rpm.mbn` SHA-256 `97500e52…`，版本串同为 `RPM.BF.1.7-00128`。设备现有证据：用户态 fingerprint 为 `2009080001`，运行内核构建时间却精确匹配 OTA 201203 boot reference（`4.4.205-perf+ Thu Dec 3 03:34:06 CST 2020`），boot 分区读回被拒；A0 GPT 只确认 `rpm`/`rpmbak` 各 128×4096 B 分区布局且 `firmware_body_read=false`，没有 `rpm` 内容摘要/读回。结论：**包内候选身份可核对，手机当前运行 RPM 仍是 unknown**。
- **R2.35d RPM 日志能力**：候选 `rpm.mbn` 的 `G-LINK ULOG` 字符串只在 RVA `0x2fe8`，唯一代码引用为 `0x2fd4`（位于 `0x2fc4`），没有发现可归属 APSS cleanup 的事件结构；两候选各 14 行（7 例×2 内存条件，共 28 行）均未执行 ULog 相关 PC（`0x2fc4/0x2fd4/0x10988/0x10990/0x10a0c`，`ulog_related_pcs_reached=[]`），没有观察到事件写入。Q10 与 Lineage `rpm_log.c`（SHA-256 `8fffd2e5…` / `2e20bcf4…`）语义一致：`/sys/kernel/debug/rpm_log` 是只读 debugfs，读取 RPM 共享内存 ULog 环，按 `[(u32)length][raw bytes]` 打印 `0xXX` 原始字节，不写入/清除远端环；只提供长度与原始 payload，不解析事件类型、peer、boot、请求/序号或重置状态，也不加时标。环由 RPM 写入且会覆盖旧内容；Linux reader 在 open 时从当前 head 建立私有 read_idx，遇到未对齐/本地缓冲上限会停止复制，50 ms 重试，且没有任何 UEFI/DarwinBoot/XNU 侧消费者或 handoff。历史 ramoops 只证明另一个 4.4.153 boot 曾 probe OK；另一 Android 启动的原始日志不能当作 XNU 同启动证据。
- **R2.35e 同启动验证设计**：必须用同一 `boot_id/nonce`、`ebs_attempt`、`session_id`、`request_id`、`fifo_base/size` 串联 callback_start、open 结果、64 B TX 发布、RPM 侧 `0x46ce` 四次写（目标对象/实际描述符地址/值/时间）、按序四索引零扫描、NPA `rpm_mq` pending/drain 与 `glink_close`、前级最后访问/release、EBS success、XNU 首次访问。三项独立门仍为 unknown：链路复位需同启动、可归属的 RPM 写/复位记录（当前仅能证明候选分支条件）；NPA 排空/前级退出需 reviewed Npa/Glink 证据或外部 trace；AP FIFO 独占需 XPU/SMMU 或平台 owner 契约。现有证据没有生成三门的同启动记录，且 `rpm_log` 无解码 schema/跨 EBS 消费者。**结论：不具备上机条件，不打包、不重复 AP 侧回调/全零探针；单一最有判别力的下一输入是同启动可归属 APSS `glink_ssr` 的 RPM 侧 `0x46ce` 写/链路复位证据（连同当时运行镜像哈希）。**
- **验证**：Windows `test_cheeseburger*.py` 318/318、`tests/a540` 383 passed（4 skipped）；其中重放器 30/30、cleanup audit 7/7、evidence audit 5/5。覆盖时间边界、同刻顺序证据、有限时标、复位写绑定/布局/乱序/后写、未知目标两种分配器条件、候选与设备身份边界、RPM log 只读/无解码边界。Mac 同步后重放器 30/30；缺外部候选资产及 Unicorn/Capstone 时 cleanup/evidence 分别按 7/5 skip 记录，不能当作已测。

### R2.36 RPM UUID/分区比对、SMEM/socinfo 与 NpaDxe rpm_mq 审计（2026-12-30，offline）

审计报告：`uefi-rpm-r236-identity-npa-audit-20261230.json`（SHA-256 `45c0622f4da537ea7870600e1a18b12e325a2fa2ce31d5ae92f18a853e439231`）。

- R2.36 独立解析两候选 `rpm.mbn`。二者同为 `RPM.BF.1.7-00128`，但 RVA `0x90040`（文件偏移 `0x2b024`）的 `OEM_IMAGE_UUID_STRING` 不同：OPS 为 `Q_SENTINEL_{A2663CE5-C09D-4D7A-B288-5100461EEFB0}_20200908_0002`，OTA 为 `Q_SENTINEL_{2D31DAEC-4CE6-4D79-81B5-C8042F053F9F}_20201203_0314`。在 `img/ab-runs` 与 `tools/rpm-trace-probe` 中不超过 2 MiB 的 4659 个文本记录内检索这两个 UUID、`Q_SENTINEL` 与 `OEM_IMAGE_UUID_STRING`，0 命中；167 个大文件未进入有界扫描。已有设备元数据仍为 fingerprint 200908、运行内核 201203、boot 读取拒绝，无同启动 `rpm`/`rpmbak` 正文或 UUID 读回，live RPM 仍为 unknown。
- Q10 `SMEM_IMAGE_VERSION_TABLE` 为 32 x 128 B，单块只给出 75 B CRM、20 B Variant 与 33 B Version；完整带标签 UUID 字符串长 85 B，不能作为完整字段显示。`/sys/devices/soc0/images` 只读列出这三个截断字段；单个 image 属性为 `S_IRUGO | S_IWUSR`，仅 `current_image == APPS(10)` 时允许写，默认 `current_image=0`。源码没有直接导出 RPM 的完整 UUID；没有同启动 sysfs 样本时，不能推定 UUID 被复制进三字段。停止追该接口，除非后续授权采集同启动 `images` 与 RPM 备份交叉核对。
- 实际 A 的 `NpaDxe.efi`（SHA-256 `c5b1549f...`）中，`rpm_mq` 有内部 DList count：24 B list header 的 `+0x04` 是 u32 count，append `0xffd8` 与 pop `0x10014` 分别增减；MQ context 为 40 B，含 msg-id 计数和四条 list 指针。`+0x18` 对应 holding、`+0x10` 对应 sending/完成路径、`+0x20` 为 50 节点 free list；`+0x08` 是完成/等待查找使用队列，语义仍需源码确认。context 由 `0xdeb0` 动态分配，全局 `0x18c00` 只是堆指针；`0x18c60` 是 `rpm_msg_wait` 活动计数，不是 pending 总数。没有公开 getter、固定非堆计数或 handoff 记录；只有 reviewed 仪器化按已验证镜像与堆布局采样才能读取，且只能说明采样时列表状态。
- `NpaDxe 0x1548` 与 `GlinkDxe 0x4c18` 是同一 EBS event group、同 TPL 的独立回调；静态预期 Npa 先于 Glink，实机顺序未证。Npa 在 `0x1550` 调用 close 路径，`0x1554` 返回且忽略状态，`0x1590` tail-branch 到协议卸载，没有等待 NPA 队列排空；Glink `0x4c18` 才做 open/TXv/四索引扫描。`npa_drain` 不是零扫描后的时间戳，close 返回也不证明排空。
- `scripts/cheeseburger_rpm_partition_compare.py` 只读离线比较候选与授权 `rpm`/`rpmbak` 备份，把有效载荷、4 KiB 填充、分区前缀和整分区摘要分开，处理截断、尾部差异、主备不一致与无匹配，并明确不证明当前运行 RPM 或交接/独占。`scripts/cheeseburger_uefi_glink_replay.py` 新增捕获布局域/映射依据/FIFO 边界与 8 B descriptor 非重叠校验、来源与 `model_only` 一致性、同刻 reset write 必须具顺序边及矛盾边拒绝。
- 验证：Windows `test_cheeseburger*.py` 332/332；`tests/a540` 383 passed（4 skipped）；其中重放器 33/33、分区比对 5/5、R2.35 evidence 5/5、R2.36 audit 6/6。报告与工作副本位于 `../img/ab-runs/r236-rpm-identity-npa-audit-20261230/`。本轮仅离线，未操作手机、未打包、未重试 B、未改固件/运行时/Data/OTG，未发真实 RPM/SCM/SSR；A 的 81 个模块、R3/production 关闭均保持不变。
### R2.37 NpaDxe rpm_mq 生命周期与 DxeCore EBS 被动观测准备（2026-12-30，offline）

审计报告：`uefi-rpm-r237-npa-ebs-audit-20261230.json`（SHA-256 `a7e981ae7eab27301eb79d36c562bcea283d0881e9d7a708106b8886d5c4ac82`）。

- **A 镜像与回调窗口**：实际 A 的 `DxeCore` (`0d29db8c...`)、`GlinkDxe` (`7937a8bb...`)、`NpaDxe` (`c5b1549f...`) 文件哈希、PE 大小与指令检查全部匹配。`DxeCore CoreDispatchEventNotifies` 在 RVA `0x4130`，`0x41c8 blr x8` 调用 `Event->NotifyFunction`，`0x41cc` 是返回后的首条指令；`CoreExitBootServices` 的 EBS 组通知在 `0x2c18`。这可支持在两个回调进入/返回处做被动包装，但边界观测不等于内部 close 或队列状态。
- **NpaDxe rpm_mq 生命周期**：`NpaDxe` 入口 `0x15f0` 调用 `0xdb58`，其 `0xdc84` 只调用一次 `0xdeb0` 分配 40 B context，并把指针写到 `NpaDxe+0x18c00`；原镜像只有一个 allocator 调用点和一个全局指针，没有 MQ 释放路径。context `+0x00` 是下一消息号（初值 1），`+0x08/+0x10/+0x18/+0x20` 分别指向四条 24 B DList；头 `+0x04` 是 u32 count。队列角色分别为 `+0x18` holding、`+0x10` in_flight、`+0x08` completed_unretired、`+0x20` free。节点 40 B，初始 free list 50 个；`0xe00c`/`0xe164`/`0xe280`/`0xe454`/`0xe680` 构成分配、发送、完成、回收路径。节点在队列间移动前先移除，稳态不重复计数，但移动瞬间可形成短暂缺口，单次快照不是原子。
- **可测项与阻断**：在被验证的活跃 context/list 上可读取四队列 count、下一消息号和 `0x18c60` waiter-activity（后者只是等待回调活动深度，不是 pending 总数）。`0x1201c/0x1206c` 的 Npa 内存包装实际经 `NpaDxe+0x18f58` 指向的 OSAL 服务表 `+0x90/+0x98` 分配/释放，定位服务的 GUID 为 `ae37b942-457f-4c91-a196-d9669fd347a3`；该 provider 未在可重建 EDK2/common 源码中识别，不能假定它经过 DxeCore `CoreAllocatePool`。在 provider 和 live-allocation 校验缺失前，DxeCore 不得直接解引用 `NpaDxe+0x18c00`，不能得到安全计数；应输出 unknown 而非 0，也不得把 `0x18c60` 当 pending。
- **隔离构建验证**：在 Mac APFS 隔离副本 `/Users/lss/ios16/r237-dxecore-probe-59xx` 中把 `RpmEbsCapture.h` 加入 DxeCore 源码并做 compile-only 包含/链接检查（`build -s -n 0 -a AARCH64 -t CLANG38 -p ... -m MdeModulePkg/Core/Dxe/DxeMain.inf -b DEBUG`），构建通过，产出 DxeCore 344064 B / SHA-256 `018e7d4a9c3fe27561558164ca0e926379aa42992c17f609dd96f771e44f53b7`。该变体只证明 AArch64 C 可编译，不是可启动采集镜像，未打包、未上机、未改主线默认输入。
- **同启动记录原型**：新增 `drivers/DarwinBoot/DarwinBootPkg/Driver/RpmEbsCapture.h`：4608 B 预分配记录（256 B header + 32 x 128 B event，最多 4 次 EBS attempt），含 magic/version/CRC、boot nonce、attempt、序数、单调 tick、阶段、有效位、failure reason、实际 ImageBase/callback、validated context、四队列 first/confirmation 原始计数、waiter 与 next msg id。`RpmEbsCaptureAssess` 不预设 NPA 先于 Glink；要求每对 before/after 完整且不交叠，验证镜像哈希/范围/callback、同代 context、两次读数一致和 EBS 重试只使用成功 attempt；空队列只设置 `NpaQueuesEmptyObserved`，`NpaDrainProven=0`、`RemoteResetProven=0`、`GlobalExclusionProven=0`，并固定加入 remote/last-access/exclusion blockers。所有不可读值使用 `0xffffffff`，不是零。
- **EBS 后交接设计**：DxeCore 预分配记录并在成功 EBS 组派发结束后 seal；DarwinBoot 在调用 ExitBootServices 前取得该预分配引用，返回后校验 seal/CRC/nonce/image/stage，再写入 `unixnu,rpm-ebs-capture-v1`；XNU 再重复同一校验。若回调返回后无法确认对象仍有效，最新有效点是 `NPA_BEFORE`，不能重标成 `NPA_AFTER`。本轮仅提供纯逻辑/序列化原型和主机测试，未接线 DarwinBoot 或 XNU。
- **分区比对修正**：`scripts/cheeseburger_rpm_partition_compare.py` 现在只有 `len(backup)==expected_partition_bytes` 才能报告整分区零填充匹配；237568/524287/524289 B 的 524288 预期样本均拒绝整分区匹配。只有主备都命中同一候选时才允许 `same_candidate_payload_but_tail_or_full_bytes_differ`；仅主分区命中、备份不匹配或截断时为 `primary_backup_mismatch_or_truncated`。完全缺授权备份时返回 `unknown_no_authorized_backup`。
- **验证**：Windows `test_cheeseburger*.py` 342/342；`tests/a540` 383 passed（4 skipped）；新增 R2.37 audit 6/6、分区比对 8/8、R2.36 audit 6/6、R2.35 evidence 5/5、重放器 33/33。Mac 同步后 `test_cheeseburger*.py` 342 项通过（39 skipped，主要缺本地外部 A/固件资产）、`tests/a540` 383 项通过（9 skipped），`run_host_test()` 42/42 通过（含新的 `cheeseburger_rpm_ebs_capture_core_test`）。本轮未操作手机、未打包、未重试 B、未改固件/运行时/Data/OTG，未发真实 RPM/SCM/SSR，A 的 81 个模块及 R3/production 关闭不变。

### R2.38 DALSys 分配链静态证实与 DxeCore 被动分配跟踪原型（2026-12-31，offline）

审计报告：`uefi-rpm-r238-dalsys-alloc-audit-20261231.json`（SHA-256 `2e090d22af10f2aeb90f46bc9559da7d5ed849879594153231b22cc384fd2721`）。工作目录 `img/ab-runs/r238-dalsys-alloc-ebs-20261231/`（`r238-dxecore-build/DxeCore.efi`、`r238-dxecore-build.log`、`build-summary.json`、`r238_patch_dxecore.py`、`r238_dxe_glue.h`）。

- **静态链成立**：实际 A `MSM8998PKG_UEFI.fd`（SHA-256 `d5b4390f...`）解压后 inner FV SHA-256 `ec94cf5e...`；DALSys PE body 在 `0xf7b08`（MZ 起点；交接里的 `0xf7b0c` 是 FFS section body 起点，差 4 B 公共 section 头），SHA-256 `af43ce11...`；NpaDxe PE body 在 `0x15dcd8`（交接里的 `0x15dcdc` 同理差 4 B），SHA-256 `c5b1549f...`；DxeCore 在 `0x408`，`0d29db8c...`。DALSys PE 字符串确认 QcomPkg `DALSYSYSDxe/DALSys.dll`。
- **DALSys 安装接口**：`DALSys+0x14e0/0x14f0` 取 `DALSys+0x2b3b0` 的 gBS；`0x14e8..0x1508` 以 `x1=DALSys+0x1b050`（GUID 字节 `42b937ae7f45914ca196d9669fd347a3` = `ae37b942-457f-4c91-a196-d9669fd347a3`）、`x2=DALSys+0x1b090`（interface，`+8=0x145c`）调用 `gBS+0x148` (`InstallMultipleProtocolInterfaces`)。gBS 由 `0x1f94` 从 `[SystemTable+0x60]` 取 BootServices 写到 `DALSys+0x2b3b0`（`0x1fb4/0x1fbc`）；调用链 entry `0x103c -> 0x11c0 (0x1084) -> 0x1f94 (0x1240)`。
- **NpaDxe 获取第二张表**：`NpaDxe 0x12fb4` 以 `NpaDxe+0x180c0` 的同一 GUID、`NpaDxe+0x18f50` 为 out 调用 `gBS+0x140` (`LocateProtocol`)（gBS 来自 `NpaDxe+0x189c8`，由 `0x27bc` 在 `0x27e4` 写自 `[SystemTable+0x60]`，entry `0x103c -> 0x11c0 -> 0x27bc`）。路径 A `0x12f44..0x12f6c` 和路径 B `0x12f88..0x12fb0` 通过 interface `+8`（`DALSys 0x145c`）把 `DALSys+0x1b0a8` 写到 `NpaDxe+0x18f58`（`0x145c` 的 `0x1468/0x1470/0x1474`）。NpaDxe 内没有对 `0x18f58` 的直接 store，也没有绕过 `0x18f58` 的分配回退（`0x130c8/0x130e4` 在空指针时返回 -1）。
- **OSAL 表映射到实际 DxeCore**：`DALSys+0x1b0a8 +0x90/+0x98` 分别指向 `DALSys+0x36c8 / 0x3700`；`0x36c8` 取 gBS，置 `w0=4` (EfiBootServicesData)，调用 `gBS+0x40` (`AllocatePool`)；`0x3700` 调用 `gBS+0x48` (`FreePool`)。实际 A `DxeCore` 的 `mBootServices` 在 RVA `0x35000`，`+0x40=0x79f0` (`CoreAllocatePool`)、`+0x48=0x7fe0` (`CoreFreePool`)、`+0x140=0x13f50`、`+0x148=0x6360`，与 EDK2 `e7aac7fc` 的 `DxeMain.c/Pool.c` 符号和指令检查一致。`CoreInternalAllocatePool` 还供 `MemoryProfileRecord.c` 内部使用，但 NpaDxe 路径只到 `CoreAllocatePool`；hook 放在 gBS 表项可覆盖该路径且不误收内部 profile pool。
- **NpaDxe 分配包装契约**：`0x1201c` 把用户大小 +4 后经 `0x130c8`（→ DALSys `0x36c8` → gBS AllocatePool）分配，把用户大小 u32 写到分配首 4 B，返回 base+4；`0x1206c -> 0x130e4 -> DALSys 0x3700 -> gBS FreePool`。因此 MQ context 用户指针 `P` 对应 tracker 地址 `P-4`、大小 `0x2c`、头值 `0x28`；四个 list header `L` 对应 `L-4`、大小 `0x1c`、头值 `0x18`；pool type 均为 4。在 `CoreAllocatePool` 观察到的返回地址链为 `RA0=DALSys+0x36f0`、`RA1=NpaDxe+0x12040`，`RA2` 对 context 为 `NpaDxe+0xdec8`、对 list header 为 `NpaDxe+0xff54`、对 node 为 `NpaDxe+0xdf28`。
- **原型实现**：新增 `drivers/DarwinBoot/DarwinBootPkg/Driver/RpmAllocTracker.h`（固定 128 项、调用方提供存储、零分配；记录 alloc 成功/失败/free/地址复用；generation 单调且不复用；表满、重复 live 地址、generation 耗尽均 latch `FailClosed`，此后所有验证返回 unknown）与 `RpmEbsAllocSample.h`（`CaptureToken` 先读已验证 NpaDxe 的 `+0x18c00` 全局，再用 tracker 校验 `P-4` 的 live/size/type/owner/generation 后才读 header/context；四个 list 同样先验证再读；`Sample` 用 token 的 generation 复核后读四队列 count/waiter/next id 各两次，输出既有 `RPM_EBS_READ_SET`）。只接受 `NPA_BEFORE/NPA_AFTER`，任何声称“close 内部”的 stage 在零读取下拒绝；没有 close 内部观测能力。
- **主机回归**：新增 `tests/macos/cheeseburger_rpm_alloc_tracker_core.cpp`（4 个测试函数），覆盖 alloc 成功/失败、释放/二次释放、地址复用换 generation、重复 live 地址 fail-closed、表满 fail-closed、generation 耗尽、错 owner/size/type/untracked 指针零用户读取、无效 list 不被读、旧 token/释放重用/跨 boot/非边界 stage 拒绝、count 读失败→UNKNOWN、两次读数变化→`COUNT_CHANGED` 且 effective count UNKNOWN、EBS attempt 1 失败后 attempt 2 用新 generation、`RpmEbsCaptureAssess` 集成。Mac `run_host_test()` 43/43 通过（原 42 + 新 1）；Windows `test_cheeseburger*.py`、`tests/a540` 通过。
- **隔离编译**：在 Mac APFS 隔离副本 `/Users/lss/ios16/r238-dxecore-alloc-60xx`（从 r237 副本克隆并先撤销 R2.37 钩子）把 tracker hook 接入 `CoreAllocatePool`/`CoreFreePool`，把 `RpmEbsR238InvokeNotify` 接入 `CoreDispatchEventNotifies` 的 `NotifyFunction` 调用点；build 成功（exit 0），DxeCore 360448 B / SHA-256 `fe3ccb0b3b77b3d3cd0c6dd500451bfd1bd711d041f299b59c204da555756b8e`，build log SHA-256 `b873c74c...`；`mRpmAllocTracker` 位于 `0x392a8`（0x2440 B），CoreAllocatePool 现为 `0xdb60`、CoreFreePool `0xe400`。反汇编确认 `0xdb8c/0xdb90/0xdb94` 以 `x29` 帧链生成 `RETURN_ADDRESS(2)`、`0xdba0` 生成 `RETURN_ADDRESS(1)`，CoreAllocatePool 内联初始化 tracker。构建有 2 条 `-Wframe-address` 警告（非 error）；记录原型中读取 provider 是永远失败的 stub，且未 Arm，实际不会触碰任何内存。该变体仅证明编译/链接可行，不是可启动镜像，未打包、未上机。
- **边界**：上一轮“provider 未知”的阻塞已静态解决（DALSys → gBS → CoreAllocatePool/CoreFreePool）；剩余具体未知为：真实启动中 tracker 是否看到预期分配、NPA/GLINK 回调实际顺序、NpaDxe close 内部状态与返回（DxeCore 边界不可见）、远端 RPM 复位与 AP FIFO 独占（仍需外部证据）。空队列/局部快照仍不能证明排空、复位或独占；R3、production、Native 提交门全部保持关闭。

### R2.39 A + DxeCore 分配跟踪/EBS 捕获诊断：实现、隔离构建、单次上机（2026-12-31）

基线 `80db1c72`。实现提交 `9efdb702`（GLINK 注册入口修正、owner gate、SHA-256、handoff 逻辑）、`44d76723`（DxeCore 诊断 glue 落地仓库源外的隔离补丁、DarwinBoot 交接、XNU reader、ADT placeholder）、`e934ad74`（R2.39 预检审计与 a540/source pin 刷新）、`70ba53b2`（AdtNode host harness 适配），文档收口见本提交。**严格按授权只执行一次临时 fastboot boot，不重试、不刷写、不重试 B、不发 RPM/SCM/SSR、不改 Data/OTG；R3/production 关闭。**

- **GLINK 注册入口修正（评审发现的关键漏报）**：实际 A `GlinkDxe` 在 `0x148c/0x14a0` 把 `NotifyFunction = ImageBase+0x1464` 注册给 `CreateEventEx`（`0x14b8`，EBS group GUID `27abf055-...`），`0x1464` 是 `b 0x4c18` 跳板（word `14000ded`）；`NpaDxe` 在 `0x15f8/0x160c` 注册 `0x1548`（直接函数体）。RpmEbsCapture.h 现以 `RPM_EBS_GLINK_ENTRY_RVA=0x1464` 作为 DxeCore 实际拿到的回调地址，`RPM_EBS_GLINK_BODY_RVA=0x4c18` 单列；`RpmEbsGlinkEntryIsTrampoline` 与审计验证跳板字；捕获/评估/测试均按注册入口 0x1464。`0xf7b08/0x15dcd8` 与交接文本 `0xf7b0c/0x15dcdc` 的 4 B section 头差异继续保留说明。
- **安全分配归属门控**：不再对全部分配做 `RETURN_ADDRESS(1/2)` 帧链遍历。`RpmEbsAllocGateCode` 只在 `PoolType=4 && Size∈{0x1c,0x2c}` 时，先校验 `RA0-4..-16` 的 DALSys `0x36ec blr x9 / 0x36e8 ldr x9,[x10,#0x40] / mov x2,x8 / mov w0,#4` 精确指令字；仅当 RA0 证实为 DALSys `0x36f0` 后，才通过 CoreAllocatePool 传入的 x29 读一档 `[x29]` 得到 DALSys 帧、`[fp+8]` 得 RA1；仅当 RA1 的 `0x1203c bl 0x130c8 / 0x12038 add x1,sp,#8 / 0x12034 add w0,w19,#4` 字匹配后才读 `[DalsysFp]`→Npa 帧、`[fp+8]` 得 RA2，并校验 `RA2-4` 的 BL 目标为 `RA1-0x24`（NpaDxe `0x1201c`）。通过后才把 NpaDxe 的分配写入 128 项 tracker；其它分配零帧读取。free 只按 tracker 已知地址退役；generation 单调不复用；表满/重复/耗尽 fail-closed。
- **真实 Arm/BeginAttempt/Seal 与交接**：隔离 `r239_dxe_glue.h` 在 DxeCore 初始化阶段生成启动 nonce（两次 `GetPerformanceCounter()` + DxeCore handle/table 地址的 FNV 混合，非 RNG）、初始化 tracker、安装私有 protocol `1c8b5f6e-4d2a-4f3b-9e77-3a22c15b6107`（暴露预分配 4608 B 记录地址与 nonce）。`CoreExitBootServices` 在 EBS 组通知前 `RpmEbsR239BeginEbs`：按已加载镜像的 size+实际 A SHA-256 找出 NpaDxe（`c5b1549f...`）与 GlinkDxe（`7937a8bb...`），核对 Glink `+0x1464` 跳板字与 Npa `+0x1548` 序言，`RpmEbsCaptureInit` 后 `BeginAttempt(1)`；通知后 `FinishEbs` 调 `FinishAttempt(1,success)` 并 `Seal`。`CoreDispatchEventNotifies` 的 `NotifyFunction` 调用点经 `RpmEbsR239InvokeNotify`：NPA 走 token→Sample→`RecordBoundaryAllocation`（带 generation/sequence），失败记录 `RecordBoundaryFailure` 具体 reason 与全 UNKNOWN；GLINK 记注册入口 `0x1464` 的 before/after。DarwinBoot 在 EBS 成功后用 `RpmEbsHandoffValidateAndCopy` 校验 protocol signature/version/size/nonce、record state=2 与 CRC，再复制到 ADT `/chosen/unixnu,rpm-ebs-capture-v1`（4608 B 零占位已在 board.toml，失败则清零）。XNU `CheeseburgerRpmEbs.h` 在 `cb-rebs=1` 时读取并 `IOLog` 摘要；普通启动（占位全零）静默。
- **预检（全部 true）**：最终 boot `cheeseburger-r239-A-rebs.img` 81,379,328 B / SHA-256 `58915470b5c408edccc93d0efcb7a238c75d78212f37a71c6ef6ec0d7cb3e24f`（模板 81,383,424 B，余 4,096 B）；内嵌 FD SHA-256 `97fee6a85f715e65fe8619a182e3a3a9c69e3e5cecac63cb6290b09269f5e68c`；FVMAIN 81 模块、GUID 顺序与 A 一致，Npa/Glink PE 哈希不变；DxeCore 368,640 B / `729414c98563322cb3aaa73a4a48e1d0ac02c484f50e3dc178a56cc74d80e289`（含 protocol GUID、A Npa/Glink 哈希）；payload `21c325a1...`、payload kernel `66c097cb...`、ADT `b57df701...`；args `992 + NUL = 993/1024`，含 `cufsroot=1`、`offline-scaler-cpu=1`、`cb-rebs=1`；ADT `/chosen/unixnu,rpm-ebs-capture-v1` 4608 B 全零占位，`/chosen/unixnu-log` 为 debug=1/sinks=2/serial=1；payload kernel 含 `CB-REBS` 与属性名。隔离构建 `build-fd.log` 记录 FVMAIN `[99%Full] 6706496 total, 6706488 used, 8 free`，有 1 条 DarwinBoot `const EFI_GUID*` 警告（非错误）与 1 条既有 simple-init iconv 警告；与 A-main 相比 48 个模块因隔离路径 DEBUG 字符串变化而不同，DxeCore/DarwinBoot 为预期改动。回退 A（R2.32a）SHA-256 `d363ff96...` 保留。证据：`img/ab-runs/r239-ebs-diagnostic-20261231/r239-preflight.json`。
- **单次上机结果**：目标 OnePlus 5 `16149951` 已在 fastboot；仅执行一次 `fastboot -s 16149951 boot cheeseburger-r239-A-rebs.img`，exit 0（`Sending 79472 KB OKAY [2.060s]`, `Booting OKAY [10.094s]`, 12.186s）。COM11 采集 6,191 UXNL1 帧 / 6,400,416 B（com.txt 7,192 行）：`SHNGROOT v1`、`Got boot device`、`launchd`、`Early boot complete`、`SpringBoard`、`IOMFB: driver commit` 均出现；心跳 HB=2..5829 共 5,827 条（采集流中缺 1 个号 697，属抓取 gap），无 panic/900E/watchdog 标记。**但 `CB-REBS` 在 com.txt、com.raw、com.txt.jsonl 中计数均为 0**：没有看到任何诊断记录日志，无法证明 DxeCore 记录已产生/复制或 XNU 读到。可能原因：(1) ADT 槽未写入（DxeCore 未识别镜像/未 Begin 或 DarwinBoot 校验失败→清零，XNU reader 对非 `REBS` 静默）；(2) XNU reader 虽执行但在 USB CDC 日志传输接入前已 IOLog，被丢弃；(3) `cb-rebs` 未按预期解析。单次采集无法区分。按“记录不全/失效即停止”的要求，**未重试、未再上机、未写 RPM**。
- **下一步（离线）**：在 `cb-rebs=1` 下让 XNU reader 无条件输出一行槽状态（4 字节 magic/state、slot 长度、首 16 B、是否全零），并把调用点移到 USB CDC 日志 sink 已接入之后（例如 `inputThread` 内延迟一次性调用）；同时可在 DarwinBoot 路径增加一个可读失败标记（若无独立读回渠道则不猜）。在再次取得明确“槽未填”或“槽有效但日志丢失”的区分前，不消耗下一次上机机会；R3/production 保持关闭。

## R2.40（2026-12-31，仅离线）：修正 DxeCore 端序与运行时整镜像哈希，并补齐分阶段交接

- R2.39 单次实际启动未输出 `CB-REBS`，离线最终复核确认两个独立生产端阻断：`NpaDxe+0x1548` 的字节是 `fd 7b bf a9`，小端 word 为 `0xa9bf7bfd`，旧 glue 却与 `0xfd7bbfa9` 比较，导致 `RpmEbsR239BeginEbs` 在 `CaptureInit` 前必然返回；同时旧 `FindImages` 在 EBS 对运行中的整幅 `Loaded->ImageBase` 哈希后与未重定位、未初始化的文件 SHA 比较，而 NpaDxe 的 `+0x18c00` MQ 指针、`+0x189c8` gBS 等数据在运行时必然变化。
- 新实现（`RpmEbsImage.h`、`uefi-r240/`）：在 `CoreLoadImageCommon` 成功点对原始 PE 源缓冲实测 SHA-256 并比对 A 固定身份，另在加载后实测 `.text` SHA-256；EBS 时先校验同一 live handle/base/size/entry 及 `.text` 摘要，绝不把运行时整镜像哈希冒充文件哈希。卸载会失效旧实例；DALSys、NpaDxe、GlinkDxe 均受身份约束。分配回溯必须在已验证 DALSys/NpaDxe 范围内、且相对 `CoreAllocatePool` 实际帧与初始化栈锚点有界，才读取既定 x29 两档。
- 真实 A PE 模型复现：Npa 文件整幅 SHA-256 `c5b1549f...`，模拟正常运行时数据初始化后为 `2edca797...`；`.text` 在两者均为 `e0417c8b...`，篡改 `.text` 后为 `568bcaa0...`。最终 DxeCore PE 反汇编为 `mov w10,#0x7bfd; movk w10,#0xa9bf,lsl #16; cmp/b.ne`，已不含旧 `0xfd7b` 比较；`CoreLoadImageCommon`/`CoreUnloadAndCloseImage`、`CoreExitBootServices`、`CoreAllocatePool` 接线均见 `disassembly-evidence.txt`。
- 分阶段协议与 XNU：protocol v2 记录 stage/failure/callback mask/events/record state；tracker 与 4608 B record 在 DxeCore EarlyInit 从固定 `.bss` 改为 BootServicesData pool 分配；DarwinBoot 在最终内存图循环前 `LocateProtocol`，EBS 后无论成功失败都写 `unixnu,rpm-ebs-status-v1`（96 B），区分未填、协议缺失/坏签名、slot 无效、CRC/nonce 等失败并把无效 record 槽清零。XNU 在 `cb-rebs=1` 下先用 `PE_boot_args()` 精确 token 与 `PE_parse_boot_argn` 交叉门控，释放 `/chosen` 前复制两份属性，后台线程等待 USB CDC `tx_ready` 后限次输出；普通启动静默。
- 最终离线产物：`img/ab-runs/r240-ebs-fix-20261231/cheeseburger-r240-A-rebs.img`，81,381,376 B，SHA-256 `442dfe5854f9dc587519265fd2efaa441bb98f058b1a81c564d402a19cc903d4`（模板余 2,048 B）；内嵌 FD `451e2028...`；DxeCore PE 356,352 B / `b9007543...`；payload `dfe296ad...`、payload kernel `799ebd9b...`、ADT `930f4df3...`。args 47 项各唯一，992+NUL=993/1024，含 `cufsroot=1`、`offline-scaler-cpu=1`、`cb-rebs=1`；ADT 4608 B capture 槽与 96 B status 槽均全零，`unixnu-log`=debug 1/sinks 2/serial 1。FVMAIN 生成值 6,698,304/6,698,296/8 B（`NumBlocks=0` 自适配，8 B 只是对齐余量；依赖容器 FVMAIN_COMPACT 尚余 4,958,376 B），build log SHA-256 `758d5d28...`；preflight JSON `r240-preflight.json` SHA-256 `2885025e...`。A 回退 `d363ff96...` 保留。
- 验证：Mac `-j 8` 重建 kernel（`b78471e8...`）与 debug/serial payload，再打包回读；`run_host_test()` 45/45、`test-adt-window.py` 32 项拒绝用例、`a2b29_adt_handoff.py` 真实 ADT 回放、Mac `test_cheeseburger*` 354（50 skipped）、`tests/a540` 383（9 skipped）；Windows `test_cheeseburger*` 37 文件（含 R2.40 audit 3/3）、`tests/a540` 383（4 skipped）。本轮未上机、未刷写、未改 Data/OTG、未发 RPM/SCM/SSR；R3/production 继续关闭。下一次仅为新的单次机器验证候选，仍需用户明确上机指令。

## R2.41（2026-12-31，仅离线）：按 FV GUID 过滤同尺寸模块、统一原始 PE 哈希语义并补齐首错/末错

- **既有真机旁证复核**：`img/cheeseburger-com-reboot-77f0645f.img` 81,381,376 B / SHA-256 `9d31c9caeca6ab1b69f509be23d90a44b25291cf4e1e7fa870a94ec9d685dee7`，解包 FD 为 `451e202819666113842d3abac5b363afc61d0a21ed676af81e665cf8a788753a`，与 R2.40 完全相同。`img/com-reboot-77f0645f-delayed.log` 去掉采集端插入的 `tx=<n>` 行标记后第 237–240 行的事件为：`CB-REBS slot present=1 len=4608 magic=00000000 zero=1 state=0 events=0 hdr=0 assess=0 crc=00000000/00000000`；`CB-REBS status ... proto=1 sig=53424552 ver=2 stage=6 fail=20 cb=0 rec=0 ev=0 darwin=2 dfail=22 slot=00000000/1/4608/0`。`fail=20` 只是锁存的首次 `LOAD_RECORD_REJECTED`，不能据此断言最后由哪个模块触发或 RPM 状态；`dfail=22` 是 `PROTOCOL_NOT_READY` 的派生结果。
- **原因复现**：实际 A FD 有六个 0xc000 PE 模块：PcdDxe、GlinkDxe、SPI、UsbKbDxe、UsbMassStorageDxe、PartitionDxe；固定 `APRIORI.inc` 中同尺寸顺序为 PartitionDxe(21) → GlinkDxe(46) → SPI(55) → UsbKbDxe(65)。R2.40 `ObserveLoadedImage` 只按 `SourceSize/ImageSize == 0xc000` 认定 GlinkDxe；后续 SPI/USbKbDxe 的同尺寸 PE 哈希失败会清零 Glink 槽并锁存 20。按 APRIORI 顺序回放：`slot_valid=false, first_failure=20, final_failure=6`。对六个模块全部 720 种排列，R2.40 模型有 600 种清空 Glink 槽、720 种锁存 20。
- **修复**：`CoreLoadImageCommon` 成功点把 `OriginalFilePath` 传给 `RpmEbsR239ObserveLoadedImage`；hook 解析 `MEDIA_DEVICE_PATH/MEDIA_PIWG_FW_FILE_DP` 的 `FvFileName`，仅当其 16 B 与 DALSys/Npa/GlinkDxe FV 文件 GUID 精确相等时才进入目标记录逻辑。非目标同尺寸模块在任何槽位/失败字段写入前直接忽略；真实目标 GUID 的替换 PE、篡改 PE 或错误尺寸仍按 `LOAD_RECORD_REJECTED` 拒绝并清零该目标槽。相同六模块用 FV GUID 过滤后：APRIORI 顺序 `slot_valid=true, first=0, final=0`，720 个排列全部保持有效且无 20；SPI PE 放到 Glink GUID、Glink PE 篡改一个字、Glink 字节放到 SPI GUID 三个反例分别得到锁定拒绝/不误触目标。卸载后旧 handle/base 失效，同址重载得到新 handle/serial，旧记录不可复核。
- **身份语义统一**：`RpmEbsCaptureInit` 现写入加载时实测的 `RawFileSha256`（不是 `LoadedTextSha256`，也不是拿预期常量冒充实测值）；运行时 `.text` 摘要仍保存并在 EBS 由 `RpmEbsImageRecordValidate` 与同一 live handle/base/size/entry 一并复核。`tests/macos/cheeseburger_rpm_r241_core.cpp` 走完 `CaptureInit → BeginAttempt → 四个边界 → FinishAttempt → Seal → protocol sealed → DarwinBoot handoff → RpmEbsCaptureAssess`：正例 `ImageIdentityValid=1`、`CaptureComplete=1`；把 `.text` 式摘要放入封存且 CRC 正确的记录时仍为 `FormatValid=1/CrcValid=1` 但 `ImageIdentityValid=0`，证明不会只看 CRC。
- **首错/末错**：protocol v2 原 `Reserved0` 改为 `FinalFailure`（布局不变）；`Failure` 继续是全程首个非零失败，`FinalFailure` 是本次 EBS/捕获最终失败。DarwinBoot sidecar 的 96 B 布局把原第二保留字用作 `ProtocolFinalFailure`；XNU 日志改用 `fail=<first>` 与 `efail=<final>`。成功路径若无首错会把 `NOT_RUN` 清为 `NONE`，最终也写 `NONE`；先有 load 拒绝后又在 EBS 失配时例如 `first=20 / final=6`，两者不再合并。
- **最终离线镜像**：`img/ab-runs/r241-ebs-guid-fix-20261231/cheeseburger-r241-A-rebs.img` 81,381,376 B / SHA-256 `f25871aad25ed2445adac9c66b0ca3d996bca5832c527f68438a4ae9f9060b18`；内嵌 FD `aba7257009bf485589e93ad1c8086d72c2357dbc30b1f5742733a62573703bbf`；DxeCore PE 360,448 B / `760ac8de339028e8d561c2a68805170b59c08f309ef54358be9c26b583d290d7`；payload `ab4c55cd0a9d925828f89ac10537ef162901775dfb1f0d791c17a45e638c4920`；payload kernel `57c227cb49ca022d3d58d4c1b004a4f8d0ffb267bdcf8ddc5e8b7644cab0baaf`；ADT `15359448193fa0f27eac31c9a4ba291866fe31648010a1ec78627067ad46749c`；kernel build `93e8474eae31bf5cb10f2ec43b3ca907b9c07d3e193a33d77ce913e5974b1ef1`。args `992+NUL=993/1024`，47 项唯一，含 `cufsroot=1 offline-scaler-cpu=1 cb-rebs=1`；ADT capture 4608 B、status 96 B 均为零占位；FVMAIN 生成值 `6,702,400 / 6,702,392 / 8 free`，依赖容器 `FVMAIN_COMPACT` 尚余 `4,958,152 B`；模板余 `2,048 B`。R2.40 镜像及 R2.32a 回退 `d363ff96…` 保留。
- **验证**：Mac `-j 8` 重建 kernel/payload；`run_host_test()` 46/46；`test-adt-window.py` 32 个拒绝用例；A2b.29 真实 ADT 回放；Mac `test_cheeseburger*` 357（53 skipped）、`tests/a540` 383（9 skipped）；Windows `test_cheeseburger*` 357/357、`tests/a540` 383（4 skipped）；隔离 UEFI FD 构建 exit 0（仍仅既有 simple-init iconv 警告）。预检 `r241-preflight.json` SHA-256 `7ef087d45a8d5eeed224b7a2cdd83077af45a55597517752077860c3ba28a096`。
- **上机验收（尚未执行）**：需要用户再次明确授权后，才对 R2.41 做一次 RAM-only `fastboot boot`，不重试 B-main。预期正常路径 `slot ... magic=53424552 zero=0 state=2 events>0 hdr=1 assess=1`，`status ... stage=13 fail=0 efail=0 cb=f rec=2 ev>0 darwin=1 dfail=0`，以及 `assess ... ident=1 complete=1`；若出现非零 `fail/efail` 或 `record-invalid`，按阶段码停止，不能把一次空槽或单次全零当作远端复位/AP FIFO 独占证据。R3/production 保持关闭。

## R2.42（2026-12-31，仅离线）：CB-REBS 判读器与同启动 nonce 边界复核

- **基线与范围**：实现 `0879210e`；保留 R2.41 候选 `img/ab-runs/r241-ebs-guid-fix-20261231/cheeseburger-r241-A-rebs.img`（SHA-256 `f25871aad25ed2445adac9c66b0ca3d996bca5832c527f68438a4ae9f9060b18`）待测。本轮只改主机脚本、测试与文档，不改固件、UEFI、内核、ADT、payload 或启动镜像，不操作手机，不发真实 RPM/SCM/SSR，R3/production 保持关闭。
- **工具**：`scripts/cheeseburger_cb_rebs_interpret.py`。可一次接收多个日志，按 `t=` 时间戳、非 CB-REBS 行和时间间隔/倒退切分启动块，不把上一块 `slot` 与下一块 `status/assess` 拼接。输出独立字段：`capture_valid`、`record_integrity_valid`、`identity_valid`、`capture_complete`、`callback_order`、`allocation_verified`、NPA `pre/post` 计数、原始 blockers 与名称、`handoff_status_valid`、`status_clean`、`acceptance_ready`、`reasons/contradictions/warnings`。未知 NPA 计数 `0xffffffff` 转为 `null`，绝不当零。
- **日志归一化**：采集端插入的 `tx=<n>` 行尾标记会与下一物理行合并并保留原始行号范围（旧日志第 238–239 行由 `da` + `tx=...` + `rwin=2` 还原为 `darwin=2`）。归一化仅保护合法布尔字段 `ctx=0/1`，避免旧全局正则把 npa 行尾的 `ctx=1` 误当 `tx=1` 传输标记；`scripts/cheeseburger_rpm_r241_audit.py` 已复用同一归一化函数。
- **旧真日志回放**：命令 `python scripts/cheeseburger_cb_rebs_interpret.py ../img/com-reboot-77f0645f-delayed.log --json` 得 1 个完整报告块、`report_complete=true`、`capture_valid=false`。`slot present=1 len=4608 magic=00000000 zero=1 state=0 events=0 hdr=0 assess=0 crc=00000000/00000000`；`status proto=1 sig=53424552 ver=2 stage=6(EBS_BEGIN) fail=20(LOAD_RECORD_REJECTED) cb=0 rec=0 ev=0 darwin=2(INVALID_ZEROED) dfail=22(PROTOCOL_NOT_READY)`；旧日志没有 `efail`，故 **final failure 明确为 unknown**，不是 0 或 6；`record-invalid header=0 assess=0`，无 `assess/npa/verdict`。`fail=20` 只是锁存首错，不能定位最后失败模块或推断 RPM 状态。
- **合成夹具（均在文件首行写明 `SYNTHETIC FIXTURE - NOT DEVICE CAPTURE`）**：`tests/fixtures/rpm_ebs/` 在 R2.42 时 7 份，R2.43 按主机 C++ 评估结果纠正并扩充为 10 份。`synthetic_r241_positive.txt`：`capture_valid=true/acceptance_ready=true`、`npa_before_glink`、`alloc=1`、`pre/post=[0,0,0,50]`、blockers=`0x00700000`；但仍只表示单点空队列观测，不证明 drain/远端复位/FIFO 独占。`legacy_missing_efail.txt`：记录可判为有效但末错 unknown、`acceptance_ready=false`。`truncated.txt`、`duplicate_conflict.txt`、`status_mismatch.txt`、`bad_identity.txt` 均为无效；`two_boots.txt` 明确切成 2 块，两个块都不完整，禁止跨启动拼接。另有 `assess ok=1` 但 `crc=0`、未知计数哨兵、时间间隔切块及 `tx`/`ctx` 归一化回归。
- **nonce 边界复核（只读源码）**：`scripts/cheeseburger_cb_rebs_interpret.py --json` 同时输出 `nonce_boundary_review`，6 项源码检查全部为真。DarwinBoot 确实比较 sealed record `Header.BootNonce` 与 DxeCore protocol `Protocol->BootNonce`，并核对 `RecordAddress` 后复制到 ADT；sidecar 从 protocol 复制同一 nonce。XNU 的 `CheeseburgerRpmEbs.h` 调用 `RpmEbsCaptureAssess(..., gSummary.header.BootNonce, ...)`，即将 record header 自己的 nonce 回传给 `ExpectedBootNonce`，因此 `CROSS_BOOT` 检查是**自比**；日志也未打印 record header nonce，无法与 sidecar `nonce=` 做独立比较。DxeCore nonce 是本地诊断关联 token，不是密码学 boot 身份。
- **可保障 / 仍不可观测**：可保障的是 protocol/record 内部 nonce、地址、CRC、封存态、原始 PE 文件身份、callback 完整性与事件一致性；仍不可独立观测的是前级写者是否退出、AP FIFO 是否唯一写者、物理 RPM 队列/远端复位/ACK，以及外部 bootloader/TZ 对本次 nonce 的独立绑定。`assess ok=1` 只表示 `FormatValid && CrcValid`，不是采集完整或身份有效；`empty=1` 不是排空或独占证据。
- **验证**：Windows `test_cheeseburger_cb_rebs_interpret.py` 17/17；`test_cheeseburger*.py` 374/374；`tests/a540` 383（4 skipped）。Mac 同步 `0879210e` 后专项 17（3 skipped，Mac 无旧 delayed log）、`test_cheeseburger*` 374（56 skipped）、`tests/a540` 383（9 skipped）。R2.41 候选及所有硬件门限不变；下一次实机仍仅按 R2.41 验收条件等待明确指令。

## R2.43（2026-12-31，仅离线）：CB-REBS 事件字段/阻断位一致性纠错

- **基线/范围**：实现 `97e92d3b`；保留 R2.41 候选 `f25871aa…` 待测。只改主机判读脚本、测试夹具和文档，不改固件、内核、ADT、payload、启动镜像；不操作手机，不发真实 RPM/SCM/SSR，R3/production 仍关闭。
- **先复现旧缺陷**：从 `3d4c10cf` 取出 R2.42 脚本与原 `synthetic_r241_positive.txt`，分别做六处单点修改：首边界 `flags=003f→0000`、`alloc=1→0`、`order=1→0`、`stage=3 fail=0→7`、`ctx=1→0`、`nonce=1122334455667788→0`。旧脚本六个变体的 `acceptance_ready_block_count` 均为 **1**，证明其只检查了日志表面完整性，未校验事件 flags/fail、顺序、分配、上下文、nonce 与 assessment/blockers 的一致性。
- **主机 C++ 真值核对**：Mac 用当前 `RpmEbsCaptureRecordBoundaryAllocation`、`RpmEbsCaptureRecordBoundaryFailure`、`RpmEbsCaptureFinishAttempt`、`RpmEbsCaptureSeal`、`RpmEbsCaptureAssess` 直接构造并打印真实可产生记录，结果如下（均为 `Format/Sealed/Crc/ImageIdentity/CaptureComplete=1`）：
  - NPA 先于 GLINK、allocation 验证：`order=1 alloc=1 blockers=00700000`；events flags 依次 `0001,01fd,01ff,0005,0007,0003`；NPA 前/后 `0,0,0,50`，`msg=42`，NPA 两事件 `gen=7 seq2=99`；非 NPA 事件计数/waiter/msg 为 `4294967295`、`gen=0 seq2=0`。
  - GLINK 先于 NPA：`order=0 alloc=1 blockers=00700000`，事件顺序/序号随之变化；仍为合法可接受正例。
  - 无 allocation 路径：NPA flags `00fd/00ff`，`alloc=0`，`blockers=00700000`，`capture_complete=1`；这是完整但分配未验证的采集，不是自相矛盾。
  - NPA_AFTER 采集中断（owner unverified）：seq3 `flags=0017 fail=9`，后续指标 unknown，`postV=0 ctx=0 alloc=0`，`blockers=00708000`，`capture_complete=1`；这是完整采集且明确报告 NPA 后样本失败，也不是自相矛盾。
  - 上下文变化：两侧快照均 valid、`alloc=1`，但 `ctx=0` 且 `blockers=00710000`；合法记录必须带 `CONTEXT_CHANGED` 阻断位。
- **实现修复**：`scripts/cheeseburger_cb_rebs_interpret.py` 新增 `event_audit` 和完整一致性校验：
  - 每个事件必须有 `PRESENT`、合法 stage/attempt、阶段对应的 `CALLBACK_RETURNED`，无未知高 flags；`ATTEMPT_BEGIN/EBS_SUCCESS/EBS_FAILED` 字段必须为 producer 实际形态；无 snapshot 时 flags/failure/counts 必须匹配未提交快照路径。
  - `SNAPSHOT_VALID` 必须同时具备 `PRESENT|IMAGE_IDENTITY|CONTEXT_VALID|SNAPSHOT_PRESENT|SNAPSHOT_VALID|QUEUE_STABLE|SCALAR_STABLE`，`fail=0`，计数/waiter/msg 均非 unknown；`ALLOCATION_VERIFIED` 与 `gen/seq2` 非零成对出现；snapshot present 但无效时必须带非零 failure 且无 valid-only 位。
  - 对 `assess.attempt` 的五个阶段唯一性、成功事件、`order` 与事件 sequence 推导值、`alloc` 与 NPA 两事件 flags/gen/seq 推导值做交叉校验；`identity=0` 必须对应 `CALLBACK_IDENTITY`。
  - `npa`/`verdict` 与 blockers 按 `RpmEbsCaptureAssess` 精确对应：`NPA_PRE/POST_SNAPSHOT`、`CONTEXT_CHANGED`、`NPA_UNFINISHED`、`NPA_COMPLETED_UNRETIRED`、`NPA_WAITER_ACTIVE` 的位与可见计数/状态一致；`ctx=1` 必须具备两侧有效快照，post 无效时这些 verdict 必须全零。`0xffffffff` 仍保持 raw + null/unknown，不补零。
  - `acceptance_ready` 现在还要求 `allocation_verified=true`、事件全部可见（`slot.events<=8`）、无 reasons/warnings/ contradictions，且 blockers 除固定的 remote/last-access/exclusion 外均为 0；`capture_valid` 仍可表示“完整但报告失败/分配未验证”的采集，与矛盾数据分开。
  - nonce 规则区分正常失败与矛盾：无 assessment 的失败 handoff 可有 `nonce=0`（合法失败路径，不记 contradiction）；若已有 XNU `assess`、`darwin=1` 或 `CROSS_BOOT` 与 sidecar 不一致，则记为矛盾或拒绝 acceptance。
- **夹具纠错**：按 C++ 探针结果重写 `synthetic_r241_positive.txt` 等旧夹具（不再使用错误的 `003f/00bf`、非 NPA 事件的伪造计数、`msg=9`）；新增 `synthetic_r241_glink_first.txt`、`synthetic_r241_no_allocation.txt`、`synthetic_r241_complete_with_post_failure.txt`，共 10 份，均首行标注 `SYNTHETIC FIXTURE - NOT DEVICE CAPTURE`。
- **修后结果**：六个原始单点变体全部 `acceptance_ready_block_count=0`；flags/order/fail/ctx/nonce 五个矛盾收回 `capture_valid=false`，单纯 `alloc=0` 变体因 events 仍带 `ALLOCATION_VERIFIED` 而判为 `assess_allocation_disagrees_with_event_fields`。真实可产生的 no-allocation 捕获则为 `capture_valid=true / allocation_verified=false / acceptance_ready=false`；真实 NPA post 失败捕获为 `capture_valid=true / blockers=00708000 / acceptance_ready=false`；上下文变化且 blockers 匹配时为 `capture_valid=true / blockers=00710000 / acceptance_ready=false`。GLINK-first 合法正例仍 `capture_valid=true / acceptance_ready=true`。
- **旧日志回放**：`com-reboot-77f0645f-delayed.log` 仍为 1 块、`report_complete=true`、`capture_valid=false`、`status stage=6 fail=20 efail=unknown dfail=22`，无 assess/npa/verdict；本轮修改未改变该结论。
- **验证**：Windows 专项 23/23，`test_cheeseburger*.py` 380/380，`tests/a540` 383（4 skipped）；Mac 同步 `97e92d3b` 后专项 23（3 skipped，无旧 delayed log）、`test_cheeseburger*` 380（56 skipped）、`tests/a540` 383（9 skipped）。仍不可由日志证明前级退出、AP FIFO 独占、物理 RPM 队列/远端 reset/ACK；`acceptance_ready` 只表示日志与 RpmEbsCapture/RpmEbsHandoff 语义一致，不是 R3/生产授权。

## R2.44（2026-12-31，仅离线）：真实 Dispatcher/DevicePath→CoreLoadImageCommon 与 FV GUID 主机夹具

- **基线与范围**：实现 `e9ab929c`（R2.44 主机夹具/审计/测试）及 `01f43de1`（R2.41 排列模型改用原始 FFS GUID、补充 `model_scope`）。保留 R2.41 候选 `f25871aa…` 与回退镜像；未改固件、内核、ADT、payload 或启动镜像，未操作手机，未发真实 RPM/SCM/SSR，R3/production 关闭。
- **实际 EDK2 构建源核对**：Mac 本地构建树 `/Users/lss/ios16/r241-uefi-main-699bcf1f/edk2-msm8998-186b2512/Common/edk2` 的提交为 `e7aac7fc137e247edad22f7ee53b9a1fba227397`，外层 UEFI 构建输入固定 `c4cf20d6`。上游文件哈希与工作树哈希均写入 `img/ab-runs/r244-fvpath-audit-20261231/r244-audit.json`；`Image.c` 工作树含 R2.41 hook，其他关键上游文件与 `HEAD` 一致。14 项源码链检查全部为真，具体：
  - `MdeModulePkg/Core/Dxe/Dispatcher/Dispatcher.c` 的 `CoreFvToDevicePath` 以 `EfiInitializeFwVolDevicepathNode (&mFvDevicePath.File, DriverName)` 和 `AppendDevicePath` 构造 FV 文件设备路径；`CoreLoadImage` 调用传入 `DriverEntry->FvFileDevicePath`、`SourceBuffer=NULL`、`SourceSize=0`。
  - `MdePkg/Library/UefiLib/UefiNotTiano.c` 的 `EfiInitializeFwVolDevicepathNode` 设置 `MEDIA_DEVICE_PATH`、`MEDIA_PIWG_FW_FILE_DP`、`sizeof(MEDIA_FW_VOL_FILEPATH_DEVICE_PATH)` 并复制原始 `NameGuid`。
  - `MdePkg/Library/DxeServicesLib/DxeServicesLib.c` 的 `GetFileBufferByFilePath` 对 FV 路径以 `EFI_SECTION_PE32` 调用 `ReadSection`，返回完整 PE section buffer，并把 `*FileSize` 设为 `ImageBufferSize`。
  - `MdeModulePkg/Core/Dxe/Image/Image.c` 的 `CoreLoadImageCommon` 保留 `OriginalFilePath = FilePath`，在无 `SourceBuffer` 时得到 `FHand.Source = GetFileBufferByFilePath(... &FHand.SourceSize)` 并置 `FHand.FreeBuffer=TRUE`；`Image->Info.ImageSize` 来自 `ImageContext.ImageSize`。R2.41 hook 位于 `ProtectUefiImage` 之后、`*ImageHandle` 成功返回与 `Done:` 之前，实参为 `FHand.Source/FHand.SourceSize`、`ImageBase/ImageSize/EntryPoint`、`Image->Handle`、`OriginalFilePath`。`Done:` 中 `FHand.FreeBuffer` 才释放 source，`OriginalFilePath` 也在其后释放；因此 hook 时三者均有效。LoadFile 分支另有 `OriginalFilePath = AppendDevicePath(...)`，FV Dispatcher 路径则直接沿用 FV 文件路径。
- **真实 A FD 结果**：`r231b-uefi-main.../A-main/MSM8998PKG_UEFI.fd` SHA-256 `d5b4390f...`（与固定的 A-main 相同）。三个目标均为 FFS `EFI_SECTION_PE32` (`0x10`) PE payload：
  - DALSys：188,416 B `0x2e000`，SizeOfImage `0x2e000`，SHA-256 `af43ce11…`
  - NpaDxe：110,592 B `0x1b000`，SizeOfImage `0x1b000`，SHA-256 `c5b1549f…`
  - GlinkDxe：49,152 B `0xc000`，SizeOfImage `0xc000`，SHA-256 `7937a8bb…`
  - 三者的 `.text` raw offset 与 RVA 相同；另外五个真实 `0xc000` 非目标 FFS GUID（PcdDxe、SPI、UsbKbDxe、UsbMassStorageDxe、PartitionDxe）均确认存在于同一 FD。
- **主机 C++ 夹具（直接编译实际 glue/header）**：`tests/macos/cheeseburger_rpm_r244_fvpath_core.cpp` 在 `tests/macos/r244_stubs` 的最小 EDK2 类型桩下直接包含 `tools/rpm-trace-probe/uefi-r241/rpm_ebs_dxe_glue.h` 与 `RpmEbsImage.h`，调用生产 `RpmEbsFvGuidFromDevicePath`、`RpmEbsImageKindForFvGuid`、`RpmEbsR239ObserveLoadedImage`、`RpmEbsR239ObserveUnloadedImage`、`RpmEbsImageRecordValidate`。夹具使用真实 FD 的 FFS GUID 原始字节和真实 PE body，构造带前缀 FV node、真实 file node、End node 的设备路径；覆盖：
  - DALSys/NpaDxe/GlinkDxe 真实 GUID + 真实 PE：均能匹配、记录原始 PE+loaded `.text` 身份并验证成功。
  - 同尺寸非目标五个 GUID：均被忽略，不改变任何 target slot 或锁存失败状态。
  - 只有前缀无文件 node、短 file node、坏前缀长度、null 参数：解析返回 false，不进入记录逻辑。
  - target GUID 配 SPI 同尺寸错误 PE：失败并锁存 `LOAD_RECORD_REJECTED`；SPI GUID 配 Glink PE：在 GUID 过滤处忽略，不锁存。
  - Glink unload 后 live slot 失效；同地址 reload 生成新 handle/serial，旧 handle 记录不能复核；篡改 `.text` 后验证失败。
  - 独立 ASan/UBSan host 编译运行也 PASS。
- **对 R2.41 排列模型的修正**：`scripts/cheeseburger_rpm_r241_audit.py` 的 `simulate_order` 不再用模块名字 `GlinkDxe` 选择目标，改为按真实 `ffs_guid_bytes == GLINK_GUID`；R2.40 对照仍按 `pe_bytes == 0xc000`。其 720 排列仍只是 **GUID/size 级加载顺序模型**，输出增加 `model_scope` 明确说明；实际 `DevicePath` 前缀遍历、节点长度、GUID 解析和记录构造由 R2.44 主机 C++ 夹具专门覆盖，不能把 720 排列当作设备路径解析证明。
- **可复用命令与产物**：`python scripts/cheeseburger_rpm_r244_fvpath_audit.py --json`（Mac 自动发现 EDK2 源码与 A FD；Windows 侧无源码/编译器时源码和 C++ 项标 skipped）。产物 `img/ab-runs/r244-fvpath-audit-20261231/r244-audit.json` SHA-256 `c65c34510381878047a0576661860afb6f25418c3da6150ba67cf347d773f09e`，`fd_ok=true`、`source_ok=true`、`host_cpp_ok=true`。
- **边界**：真实运行固件的 `FvDevicePath` 命令行前缀字节没有被设备采集；主机夹具的前缀节点是依源码结构构造的合法代表，不是实机字节。因此 `OriginalFilePath` 的来源链和解析逻辑已由源码/真实 FD/主机 C++ 证明，但具体某次启动的 DevicePath 原值、是否发生模块重载、RPM/FIFO 所有权仍为 unknown；`r244-audit.json` 的 `rpm_or_fifo_authorization=false`。本轮未上机、未重试 B、未清索引/发 RPM，后续若需实机确认只登记为待用户授权的只读/诊断事项。
- **验证**：Windows `test_cheeseburger_rpm_r244_fvpath_audit.py` 3 项（FD 通过，源码/C++ 在本机跳过）、`test_cheeseburger*.py` 383（2 skipped）、`tests/a540` 383（4 skipped）；Mac 同步后同一专项 3/3（含实际源码与 C++ 编译运行）、`test_cheeseburger*` 383（56 skipped）、`tests/a540` 383（9 skipped）。

## R2.45（2026-12-31，仅离线）：R2.41 实际 NPA 分配追踪命中核对与帧链主机验证

- **基线与范围**：实现 `2b7d59d7`；保留 R2.41 候选 `f25871aa…` 与回退镜像。本轮只改主机审计/测试/文档，不改固件、内核、ADT、payload 或启动镜像；未操作手机，未发真实 RPM/SCM/SSR，R3/production 关闭。
- **实际 R2.41 编译产物**：R2.41 FD SHA-256 `aba7257009bf485589e93ad1c8086d72c2357dbc30b1f5742733a62573703bbf`。实际模块 SHA/大小：DxeCore 360,448 B `760ac8de339028e8d561c2a68805170b59c08f309ef54358be9c26b583d290d7`；DALSys 188,416 B `af43ce11…`；NpaDxe 110,592 B `c5b1549f…`。审计逐一核对 57 个 R2.41 PE 指令 word 与 7 个分支目标，详见 `img/ab-runs/r245-alloc-hook-audit-20261231/r245-audit.json`。
- **编译后的分配路径**：
  - `CoreAllocatePool` 包装函数 RVA `0x8360`：`stp x29,x30,[sp,#-0x40]!; mov x29,sp`，在 `0x8384` 调内部 `0x8270`，`0x838c` 恢复原始 x30，`0x83a8` 把 x30 作为 `Ra0`、`0x83ac` 把 x29 作为 `FrameAddress`，`0x83b0` 调 `RpmEbsR239AllocHook` (`0x4b00`)。`CoreFreePool` 包装 RVA `0x8970` 在成功后 `0x89bc/0x89c0` 调 `RpmEbsR239FreeHook` (`0x4ff0`)。
  - DALSys `0x36c8` 有 `stp x29,x30,[sp,#-0x10]!; mov x29,sp`，`0x36e0` 请求 `PoolType=4`，`0x36ec` `blr x9` 调 gBS `AllocatePool`，返回地址 `0x36f0`；DALSys `0x36f8/0x36fc` 恢复 x29/x30。
  - NpaDxe `0x1201c` 有完整帧保存 `stp x20,x19,[sp,#-0x20]!; stp x29,x30,[sp,#0x10]; add x29,sp,#0x10`，`0x12034` 把请求大小加 4，`0x1203c` 调 `0x130c8`，返回 `0x12040`；`0x130c8` 经 `0x130d8 br x2` 尾跳到 DALSys，**不新建帧**。上下文调用者 `0xdeb0` 在 `0xdec0` 请求 0x28，`0xdec4` 调 `0x1201c`，返回 `0xdec8`；列表调用者 `0xff3c` 在 `0xff4c` 请求 0x18，`0xff50` 调 `0x1201c`，返回 `0xff54`。因此 `Ra0=0x36f0`、`Ra1=0x12040`、`Ra2=0xdec8/0xff54` 与实际帧链一致。
  - 实际 GateCode `0x4d30` 的八个 DALSys/Npa 指令常量、`bl` 编码和 `Ra2-4` 分支目标均匹配编译产物；`AllocHook 0x4b00` 的 PoolType=4、Size=0x2c/0x1c、`[FrameAddress]` 取 DalsysFp、`[DalsysFp+8]` 取 Ra1、`[DalsysFp]` 取 NpaFp、`[NpaFp+8]` 取 Ra2 也按上述布局核对。
- **直接执行生产逻辑的 host C++**：新增 `tests/macos/cheeseburger_rpm_r245_alloc_hook_core.cpp`，复用 R2.44 最小 EDK2 stubs、真实 DALSys/Npa PE 字节与 `RpmEbsImageRecordBuild`，在受控模拟帧上直接调用实际 `RpmEbsR239AllocHook` 与 `RpmEbsR239FreeHook`：
  - 真实上下文分配 (`0x2c`) 与四个列表分配 (`0x1c`) 均命中（`AllocSuccess=5`，GateHits=5）；`RpmEbsAllocCaptureToken` 得到有效 token，`RpmEbsAllocSample` 读得四队列 `[0,0,0,50]`、`msg=42`、waiter=0。
  - 错误 PoolType、错误 Size、空 Buffer、未对齐/超出 ±2MiB 锚点窗口、`DalsysFp<=FrameAddress` 的安全坏帧链均零记录且不触达非法地址；篡改 Dalsys `0x36ec`、Npa `0x1203c` 或 `0xdec4` 指令 word 均被 GateCode 拒绝。
  - `FreeHook` 后 tracker 记录变为 `FREED`，旧 token 的 `RpmEbsAllocSample` 返回 `TOKEN_STALE`；同地址再次分配得到新 generation 并可建立新 token；释放未登记缓冲区只增加 `FreeUnknown`。独立 ASan/UBSan 运行通过。
- **栈/边界风险（离线结论与最小建议）**：
  - `RpmEbsR239EarlyInit` 在实际 DxeCore 的 `0x3e68/0x3e6c` 把早期局部栈地址写入 `mRpmEbsStackAnchor`；AllocHook 只校验 `FrameAddress` 与锚点的绝对差 ≤2MiB、8 字节对齐，再读取 `[FrameAddress]`，随后仅按递增、对齐、相邻 x29 帧距 ≤0x10000 读取 `DalsysFp+8`/`NpaFp+8`，**没有证明这些 x29 值一定位于当前有效栈映射或同一调用栈**。若运行期切换栈或栈帧损坏，可能漏记合法 NPA 分配或在 GateCode 之前解引用无效 x29；离线无法证明所有 CoreAllocatePool 调用都在同一启动栈。最小加固建议：在早期初始化时记录可信启动栈范围（由 DxeCore/平台提供的上下界），四个读取点在解引用前验证 `FrameAddress/DalsysFp/NpaFp` 均落在该范围；没有该范围证据时保持拒绝，不以锚点差值替代。
  - Hook 只检查 `mRpmEbsEarlyReady`、`mRpmEbsInitializing` 和 tracker 非空，未检查 `mRpmEbsActive`/`mRpmEbsSealed`。EBS 结束后若仍有违规 BootServices 调用，理论上会继续改写 tracker；最小加固是 FinishEbs 封存后对两 hook 关闭或清空 tracker 指针（需单独评审，不能在无证据时直接改生产代码）。
  - `mRpmEbsStackAnchor` 是局部地址的数值锚点，离线无法从 PE 单方面证明实机启动栈在不同 DXE 调度阶段的连续性；上述风险不阻断静态调用链和受控主机命中，但在把记录解释为实机分配完成证据前应保留 unknown，不能把 host 命中当作设备命中。
- **产物/验证**：`scripts/cheeseburger_rpm_r245_alloc_hook_audit.py --json`；报告 `img/ab-runs/r245-alloc-hook-audit-20261231/r245-audit.json`（SHA-256 `1b5ce640cf48f237fc9cf9e433df6ec28bf3e6684d08e912a2a1335235b8caa1`），`compiled_pe_ok=true`、`host_cpp_ok=true`、`on_device_hits=unknown`、`rpm_or_fifo_authorization=false`。Windows `test_cheeseburger*.py` 385（3 skipped）、`tests/a540` 383（4 skipped）；Mac 同步后 R2.45 专项 2/2、`test_cheeseburger*` 385（56 skipped）、`tests/a540` 383（9 skipped）。R2.41 候选与回退保留；需实机验证的命中/栈身份只登记，不自动上机。

## R2.46 R2.41 启动栈范围与 EBS 生命周期审计（2026-12-31，仅离线）

基线/范围：从 `cf0d41d7` 继续，实现与修正提交 `33932667`、`ccd6b918`、`a541a455`、`005b1fac`、`a7586111`；保留 R2.41 候选 `cheeseburger-r241-A-rebs.img` SHA-256 `f25871aad25ed2445adac9c66b0ca3d996bca5832c527f68438a4ae9f9060b18` 与回退。本轮未改设备代码、固件、内核、ADT、payload 或启动镜像，未操作手机，未发真实 RPM/SCM/SSR，R3/production 保持关闭。

- **实际启动栈路径**：固定树 `Msm8998.dsc` -> `Msm8998FamilyPkg.dsc.inc` 使用 `ArmPlatformPkg/PrePi/PeiUniCore.inf` + `MdeModulePkg/Core/Dxe/DxeMain.inf`，**不包含 DxeIpl**。所以 DxeIpl 的 128 KiB 栈和 `UpdateStackHob`/`SwitchStack` 分支不是本机路径；实际是 PrePi `BuildStackHob` 后 `LoadDxeCoreFromFv (NULL, 0)`，`StackSize==0` 直接在当前栈调用 DxeCore。`DxeCore` 的启动栈仍由 PrePi `ModuleEntryPoint.S` 建立。
- **实际 PCD/产物**：R2.41 PrePi AutoGen 中 `PcdCoreCount=8`、`PcdCPUCorePrimaryStackSize=0x10000`、`PcdCPUCoreSecondaryStackSize=0x1000`、`PcdSystemMemoryBase=0x80000000`、`PcdSystemMemorySize=0xF0000000`、`PcdSystemMemoryUefiRegionSize=0x08000000`、`PcdFdBaseAddress=0xd0000000`、`PcdFdSize=0x600000`。实际 `ArmPlatformPrePiUniCore.debug` 的入口反汇编在 `0x1064..0x1094` 出现 `#0x10000`、`#0x7000`、`#0x1000` 并调用 `ArmPlatformStackSet`；`PrePiMain` `0x1b18..0x1b34` 调 `ArmIsMpCore` 后用 `csel w1,w8,w9,eq` 选择 `0x10000` 或 `0x17000` 再调 `BuildStackHob`。因此本机 MP 路径为总栈 HOB `0x17000`、其中主核活动栈 `0x10000`、7 个次核栈共 `0x7000`。按当前固定 PCD/`mSystemMemoryEnd` 计算，期望 HOB 为 `[0x16ffe9000, 0x170000000)`，主核活动栈为 `[0x16fff0000, 0x170000000)`；实际实现仍必须在运行时校验 HOB 的 GUID/type/base/length，不能把该绝对地址当作唯一信任源。
- **HOB 有效时点**：`PrePiHobLib/Hob.c::BuildStackHob` 用 `gEfiHobMemoryAllocStackGuid`、`EfiBootServicesData` 记录总栈。`DxeCore::CoreInitializeMemoryServices` 先建立初始内存服务；`CoreInitializeGcdServices` 把 HOB 列表复制到 pool 并设置 `gHobList`，同时把 stack HOB 作为 `EfiBootServicesData` 描述进 map；`DxeCoreHobLib::GetHobList` 返回该 `gHobList`。R2.41 的 `RpmEbsR239EarlyInit` 在 `CoreInitializeGcdServices` 与 `CoreInitializeEventServices` 之后调用，故 EarlyInit 到 EBS 均可从 relocated HOB list 扫描栈 HOB；`CoreTerminateMemoryMap`/EBS 不删除 HOB 列表或栈内存。
- **guard page/切换**：实际 DxeCore AutoGen 中 `PcdCpuStackGuard=0`、`PcdDxeNxMemoryProtectionPolicy=0`、`PcdHeapGuardPageType=0`、`PcdHeapGuardPoolType=0`（仅 `PcdImageProtectionPolicy=2`）。`MemoryProtection.c` 的 stack HOB/guard 分支以 `PcdCpuStackGuard` 为条件，当前不执行；因此栈没有 guard page。PrePi 的 MP 栈组合与 `ArmPlatformStackSetPrimary` 表明主核 SP 在 total HOB 顶端的 `0x10000` 区，次核在底部 `0x7000`；当前路径没有运行期自动切到 DxeIpl 栈。
- **EBS/分配可达性**：`CoreExitBootServices` 的顺序为 `BeforeExitBootServices` -> `CoreTerminateMemoryMap`；失败时发 `ExitBootServicesFailed` 并返回，不调 `Begin/Finish`，所以 pre-EBS tracking 与重试不被关闭。成功后置 `gMemoryMapTerminated=TRUE`，R2.41 才 `BeginEbs` -> `CoreNotifySignalList(EBS)` -> `FinishEbs`。`CoreAllocatePool`/`CoreFreePool` 本身不检查 `gMemoryMapTerminated`（该标志只用于 memory attributes），因此 EBS 通知回调期间仍可到达这两个 hook；停止点必须放在 EBS 通知全部返回后的 `FinishEbs`，不能在 `CoreTerminateMemoryMap` 成功时提前关。当前 R2.41 `FinishEbs` 在 `mRpmEbsActive==0` 时直接返回，且 Alloc/Free hook 都不检查 `Active/Sealed/Closed`；这是封存后仍可改 tracker 的实际缺口。
- **主机保护模型/回归**：新增 `scripts/cheeseburger_rpm_r246_stack_range_audit.py`、`tests/build/test_cheeseburger_rpm_r246_stack_range_audit.py`、`tests/macos/cheeseburger_rpm_r246_stack_range_core.cpp`。模型先要求 exact MP stack HOB geometry，再对 `FrameAddress`、`DalsysFp+8`、`DalsysFp`、`NpaFp+8` 每次读前检查 64-bit 完整范围、8-byte 对齐、严格递增、差值上限与 `+8` 溢出；缺少范围或越界拒绝且不做 memcpy。有效栈夹具维持 R2.45 的 context+4 list = 5 次命中、token/sample 通过；缺范围、次核栈、独立切换栈、边界末字、DalsysFp/NpaFp 越界/跨界/未对齐/不递增均按预期拒绝；closed 后两 hook 零读且 tracker 不变；pre-EBS 与 EBS failed retry 保持可记录。当前 R2.41 生产 hook 的 `mRpmEbsSealed=1` 后仍追加第 6 条记录已由该测试复现，说明不能把模型当作 R2.41 已修复。
- **结论/阻断**：可信主核栈范围可由实际 PrePi 栈 HOB + 精确 PCD/长度校验取得，不需要也不应继续靠 `mRpmEbsStackAnchor +/- 2MiB` 猜测。R2.41 实际 FD DxeCore `0x3e68/0x3e6c` 仍只写入局部锚点，`RpmEbsAllocStackBoundsOkay` 仍只做 `0x200000` 差值，且没有 HOB 范围/封存 latch；因此**R2.41 候选若要采用该保护，必须重新打包**。本轮按授权仅做离线源审查、主机测试与文档，未重打包、未上机；生产门/R3 继续关闭。
- **产物/验证**：`img/ab-runs/r246-stack-range-audit-20261231/r246-audit.json` SHA-256 `1fe6f7ceb9459f7f2789bc49896b8567bbc30d47781dfc05ab95d54874bc695e`；`compiled_pe_ok=true`、`edk2_source_audit_ok=true`、`edk2_pcd_audit_ok=true`、`host_cpp_ok=true`、`host_cpp_asan_ubsan_ok=true`、`trusted_runtime_range_available_by_source_path=true`、`r241_requires_repack=true`、`production_authorization=false`。Windows `test_cheeseburger*.py` 392（5 skipped）、`tests/a540` 383（4 skipped）；Mac 同步后 R2.46 专项 7/7、`test_cheeseburger*.py` 392（56 skipped）、`tests/a540` 383（9 skipped），ASan/UBSan PASS。未上机、未重打 B、未清索引或发 RPM。

## R2.47 R2.41 HOB 栈范围保护与 EBS closed/sealed 修复（2026-12-31，仅离线）

基线/范围：从 `6ad5eb07` 继续，实现与验证提交 `31da40c4`、`cad96eb5`、`f10a495f`、`4fc672d6`、`c564a4ca`、`18281684`、`5c2c6b4b`、`8bc8d87f`、`0a77c059`（文档提交见文末）；保留 R2.41 候选 `f25871aa...` 与 R2.32a 回退 `d363ff96...`。未改普通启动、USB、GPU、Data/OTG、OEM 基线或默认 RPM 门禁；未操作手机、未上机、未打包 B、未发真实 RPM/SCM/SSR，R3/production 关闭。

- **生产修复**：新增独立 `tools/rpm-trace-probe/uefi-r247/` glue/patch。`RpmEbsR239EarlyInit` 从 `GetHobList()` 扫描唯一 `gEfiHobMemoryAllocStackGuid` HOB，校验首 HOB/结束标记、GUID、类型、`EfiBootServicesData`、HOB length、`MemoryLength == Primary + (CoreCount-1)*Secondary`、4 KiB 对齐、无溢出和当前 EarlyInit 栈地址归属；PCDs 由 `DxeMain.inf` `[FixedPcd]` + `ArmPlatformPkg.dec` 接入，真实 AutoGen 为 `0x10000`/`0x1000`/`8`。范围无效时不改启动路径，只清 `mRpmEbsStackRangeValid` 并以 `RPM_EBS_FAIL_STACK_RANGE=23` 保留可判读失败；无范围时两 hook 拒绝。`RpmEbsR239AllocHook` 在每次 `FrameAddress`/`DalsysFp+8`/`DalsysFp`/`NpaFp+8` 读取前检查完整 8-byte 范围、对齐、严格递增、64 KiB 上限与 `+8` 防溢出；索引/`Ra1-12`/`Ra2-4` 防下溢；`RpmEbsAllocStackBoundsOkay` 不再使用 `±2MiB` 锚点。`RpmEbsR239FinishEbs` 在任何早退前无条件置 `mRpmEbsClosed=1`，`mRpmEbsSealed=1` 仍只在成功封存后；`AllocHook/FreeHook` 在触达 tracker 与帧读取前检查 closed。协议版本/结构不变，仅新增失败码 23 并在离线判读器命名 `STACK_RANGE`。
- **真实隔离构建**：用新 `r247-uefi-main-6ad5eb07` 隔离树、固定 `edk2-msm8998`/`Common/edk2`、相同工具链与 epoch，并在同绝对路径条件构建，避免 DEBUG_CLANG38 路径敏感差异；原始 R2.41 构建树恢复且 FD 仍为 `aba72570...`。最终 FD `31c5e2b2b13380f46522236ebae53f9bc990f0c70978dddd60d1af9a5e167e41`（6,291,456 B），DxeCore PE `8255b47bbc544f2a2e1606209ea430297c09cb42b2c32e88f649580a6196398b`（360,448 B）。与 R2.41 FD 比较：81 模块顺序相同，**仅 DxeCore 的 FFS 内容改变，其余 80 个逐字节相同**；`0x8000` 区和 DTB 指针槽 `0x7ff8` 相同。实际编译核对：`EarlyInit` 调用 `GetHobList@0x24000` 并内联 HOB/PCD 范围校验；`AllocHook` 先检查 `mRpmEbsClosed` 再取 tracker，读取前有 64 KiB 范围门，四个帧读取指令均存在；`FreeHook` 同样先 closed；`FinishEbs` 首段先写 closed 再判断 active；`RpmEbsAllocGateCode` 的 DALSys/Npa/GateCode 指令常量与 R2.41 对应值保持。
- **主机回归（直接用新生产 glue）**：`tests/macos/cheeseburger_rpm_r247_stack_guard_core.cpp` 编译 R2.47 实际 glue 与真实 FD 的 DALSys/Npa/Glink/SPI PE，覆盖 R2.44 GUID 目标/非目标与 PE 身份记录、R2.45 context+4 list 五次命中及 token/sample、R2.46 HOB 缺/重复/错长度/未对齐/溢出/错 GUID 与 PROT_NONE guard-page 零越界读取、坏帧链顺序/对齐/边界、EBS failed 重试、NPA/Glink 回调顺序及回调内仍追踪、成功/失败/未激活 Finish 后 closed 两 hook 均不可改写 tracker。`r247-audit.json` 记录 `source_ok/fd_ok/host_cpp_ok/host_cpp_asan_ubsan_ok/compiled_dxecore_ok=true`；Host C++ 普通与 ASan/UBSan 均 PASS。
- **独立封装/反解验收**：新镜像 `img/ab-runs/r247-stack-guard-20261231/cheeseburger-r247-A-rebs.img`，81,383,424 B，SHA-256 `7a2477b7d8adcd7a220570140fac77e27829c6019ebf8f4a50249ea3d8ccea9c`。反解 boot image：FD 精确等于上述 `31c5e2...`，DTB 421,048 B 与模板 `ca898a02...` DTB 一致，ramdisk 精确等于 `payload.img`（79,691,776 B / `ab4c55cd...`），kernel section `6e41854f...`。payload 与 R2.41 相同（`ab4c55cd...`），payload kernel `57c227cb...`、payload build kernel `93e8474e...`、ADT `15359448...`；args 47 项唯一、992+NUL=993/1024，含 `cufsroot=1 offline-scaler-cpu=1 rd=md0-ufs cb-rebs=1 sheng-data-persist=2...`；未增加 W1/RPM/BT/GPU 诊断参数。镜像等于模板容量（margin 0 B），FVMAIN 6,702,400 total / 6,702,392 used / 8 B free，FVMAIN_COMPACT 4,957,520 B free；模板容量、全部参数、payload、FD、DTB 与回退均通过独立审计。报告：`r247-audit.json` SHA-256 `92df9eeeaa245113613c558a07e5f90dc8998f4f900adfd1bb0b042acf3b5e2c`；`r247-preflight.json` SHA-256 `ec5cff0dbdf4c39d4dc0e5254d75d22998bca545a06e3348c94fbc07f6c0946b`。
- **验证**：Windows `test_cheeseburger*.py` 396（6 skipped）、`tests/a540` 383（4 skipped）；Mac 同步后 `test_cheeseburger*.py` 396（57 skipped）、`tests/a540` 383（9 skipped）；R2.47 host C++ ASan/UBSan PASS，实际 FD/DxeCore 编译链审计通过。R2.41 候选和 R2.32a 回退均重新核对 SHA。本轮到此停止，等待用户明确的单次上机指令；未上机、未重试 B、未清索引、未发真实 RPM/SCM/SSR，R3/production 保持关闭。

- **R2.48 NPA BEFORE/AFTER 共享 token 修复（仅离线）**：从 R2.47 继续，新增隔离 `tools/rpm-trace-probe/uefi-r248/`，仅把 `RpmEbsNpaBoundary` 改为显式接收同一调用栈 `RPM_EBS_ALLOC_TOKEN *Token`；`RpmEbsR239InvokeNotify` 在 NPA 分支进入前清零一次 `NpaToken`，BEFORE、原始 `NotifyFunction`、AFTER 共用该栈对象。AFTER 不再调用 `RpmEbsAllocCaptureToken`，只对既有 token 做上下文指针一致性读取并交由 `RpmEbsAllocSample` 复核 tracker generation/sequence。R2.47 的 HOB 栈范围、64 KiB 帧链读取门与 `mRpmEbsClosed`/sealed 生命周期原样保留。
  - 主机复现/修复：真实 PE + 非空 tracker 下，旧 `uefi-r247` 探针稳定得到 `callback_calls=1 ok=1 failed=1`（NPA AFTER 因零 token 被拒）；R2.48 对同一驱动为 `callback_calls=1 ok=2 failed=0`。新增 `tests/macos/cheeseburger_rpm_r248_npa_token_core.cpp` 覆盖 NPA→GLINK 与 GLINK→NPA、原回调恰好一次、gen/seq 一致、上下文切换为另一 live context、同址 free/realloc 后 token stale、BEFORE 失败、真实 `BeginEbs → InvokeNotify ×2 → FinishEbs → Handoff → Assess`，正常例仅保留远端/最后访问/全局互斥三个外部 blockers；Finish 后再次 Alloc/Free 零改写 tracker。
  - 隔离编译/打包：以 R2.47 构建树为基线，复制后仅替换 `Common/edk2/MdeModulePkg/Core/Dxe/rpm_ebs_dxe_glue.h`，沿用已验证的固定路径条件并恢复原 R2.41 树。`build-fd-only.sh` 使用 EDK2 `-n 0` 多线程，最终 FD `2c69efd5749672cd30b7ba15092046edd073432c5230d07c7a629939943cb75c`（6,291,456 B），DxeCore `2fecaf3ec7eeef874f8813a91e31f3f1279c589860f53348fa35f103fe96eb44`（360,448 B）；81 模块顺序不变，相对 R2.47 FD 仅 DxeCore FFS 变化，`0x8000` 区与 DTB 槽 `0x7ff8` 相同，FVMAIN 仍 `6,702,392/6,702,400`、8 B free，未扩模板。实际 DxeCore 反汇编确认 `RpmEbsR239InvokeNotify` 只在栈 `sp+0x18` 做一次 0x68-byte 清零，随后两次 `bl RpmEbsNpaBoundary` 传同一 `x2=sp+0x18`，原始回调 `blr x2` 位于两次调用之间。
  - 封装/回退：`img/ab-runs/r248-npa-token-20261231/cheeseburger-r248-A-rebs.img`，81,383,424 B，SHA-256 `2dbf8170d1ce5ecca4f4f9f0ec094a551c42f5a774407132c5a5a1264821f377`；boot 内 FD 与上述一致，kernel section `14283e32008b497278b07c45a05495408b2155d4cd49143a75d0f8c2e08ac15e`，DTB 421,048 B 与模板 `ca898a02…` 一致，ramdisk/payload 仍 `ab4c55cd…`，kernel/ADT 仍 `57c227cb…`/`15359448…`；args 仍 47 项唯一、993/1024、含 `cufsroot=1 offline-scaler-cpu=1 rd=md0-ufs cb-rebs=1 sheng-data-persist=2`；模板 margin 0 B。R2.47 `7a2477b7…`、R2.41 `f25871aa…`、R2.32a `d363ff96…` 均保留并核对摘要。
  - 审计/验证：`r248-npa-token-audit.json` SHA-256 `f5d1396a0f4e4b8df294815e91f8d4394434c793d02eba2c82402907f73c6c52`，`source_ok/fd_ok/host_ok/host_asan_ubsan_ok/compiled_dxecore_ok` 全 true；`r248-preflight.json` SHA-256 `1e652f9d44ba308c356fd33f1e7bd03c0415c91d8bd2b93d27156d1107e08673`。主机 C++ 普通与 ASan/UBSan 均 PASS；未操作手机、未上机、未刷写、未发真实 RPM/SCM/SSR、未改 Data/OTG；生产门与 R3 保持关闭，等待用户明确单次上机指令。

- **R2.49 生产链→XNU reader→CB-REBS→判读器端到端主机验证（仅离线）**：新增 `tests/macos/cheeseburger_rpm_r249_reader_pipeline.cpp`、`tests/macos/r249_stubs/`、`scripts/cheeseburger_rpm_r249_reader_pipeline_audit.py` 和 `tests/build/test_cheeseburger_rpm_r249_reader_pipeline.py`。主机直接编译 R2.48 生产 glue、DarwinBoot `RpmEbsHandoffValidateAndCopyReason`/`RpmEbsStatus*` 与当前 `drivers/CheeseburgerInput/CheeseburgerRpmEbs.h` 的实际 `captureSummary()/emitSummary()`，仅替换 IOKit/OSData/thread/pexpert 平台桩与 `IOLog` 接收端；不重写 CB-REBS 字段，不手抄期望行。输出保存至 `img/ab-runs/r249-reader-pipeline-20261231/r249-pipeline.txt`，汇总报告为同目录 `r249-audit.json`。
  - 实链样本：NPA→GLINK 与 GLINK→NPA 两种顺序均由真实 R2.48 record/status 产生，Python 现有判读器均为 `acceptance_ready=true`、`capture_valid=true`、allocation verified、blockers `00700000`；BEFORE 失败、回调中 free/同址 realloc、`STACK_RANGE=23` 均为 `acceptance_ready=false`。真实旧日志 `img/com-reboot-77f0645f-delayed.log` 仍为 `acceptance_ready_block_count=0`、`fail=20`、`final_failure=unknown`。截断（丢末事件或行中截断）、零 nonce wrong-boot 均 not ready。
  - `tx=` 传输测试：对生成的成功块分别做行中 `tx=<n>` 分割、CRLF、独立 `tx` 行与 `ctx=1` 边界，判读器均能得到同一 ready 语义；无 `tx` 标记的断行按预期 not ready。未修改 parser 逻辑，现有 R2.43/R2.44 回归保持。
  - payload reader 核对：从 R2.48 `payload.img` 的 `/EFI/UniXNU/Payloads/kernel.macho` 实测 SHA-256 `57c227cb...`，等于 payload JSON；当前 `CheeseburgerRpmEbs.h` 的全部 9 条 `CB-REBS` IOLog 格式串各命中 1 次，含 `efail=%u`，说明实际 payload reader 的格式与当前源码一致（不证明实机运行行为）。
  - 发现并记录设备侧缺口：当前 XNU reader 的 slot 行不打印 record header nonce，只打印 status sidecar nonce；若将 boot A 的 slot 行与 boot B 的其他 CB-REBS 行做**非零**跨 boot 混拼，Python parser 仍会判 ready（`wrong_boot_mixed_nonzero`）。host parser 无可比对的字段，不能在本轮修复；建议以后在 `CB-REBS slot` 行增加 header nonce 后再用同一判定器做双 nonce 比对。R2.49 审计报告记录该 gap 为 `device_side_nonzero_cross_boot_splice_is_unobservable=true`，因此单次上机必须保留单一启动原始日志且不得混拼。
  - 单次待测清单：`tools/rpm-trace-probe/R249-SINGLE-RUN-CHECKLIST.md`；本轮未改动 firmware/kernel/image、未重打包、未操作手机、未发真实 RPM/SCM/SSR，R3/production 保持关闭。

- **R2.50 UXNL1 帧级单次采集验证（仅主机，未改 XNU/镜像）**：新增 `scripts/cheeseburger_cb_rebs_capture.py`、`tests/build/test_cheeseburger_cb_rebs_capture.py` 和 `scripts/cheeseburger_rpm_r250_uxnl1_capture_audit.py`；更新 `scripts/unixnu/log.py` 的帧类型/全部 flags 常量，以及 `scripts/cheeseburger_cb_rebs_interpret.py` 的文本模式边界字段。实际发送端 `NativeCheeseburgerUsbLog.cpp` 的 `nextSequence` 是 **LOG/MARKER/STATUS 共用**的全局序号，`bootId` 为本次启动 producer 会话 id，`dropped_bytes` 为 ring 累计丢弃字节并在各类型帧头携带，in-flight 失败重放同一 sequence。采集器 `scripts/unixnu/log.py` 是 JSONL `boot_id/sequence/dropped_bytes/type/flags/payload_b64` 与 raw UXNL1 字节流的既有实现；新工具直接复用其帧常量和 `UsbStreamDecoder`，并补上 raw 字节流完全消费与 JSONL 逐帧一致性核验。
  - **帧级模式**：只把 `type=LOG` 的 payload 按接收顺序重组（保留其 `tx=<us>\\n` 帧前缀交由现有行规整逻辑处理），`MARKER/STATUS` 不进入 CB-REBS 文本但仍占用全局 sequence；允许采集起始 `sequence!=1`（记录 `capture_started_midstream=true`），之后所有帧必须连续。检查 JSONL schema、单 `boot_id`、全局 sequence 缺口/重置/乱序、相邻完全重复重放（去重）、同 sequence 冲突、`dropped_bytes` 漂移/回退、`GAP` flag、raw 精确消费与 events 重连；每块保留 JSONL 帧范围、贡献帧行号、sequence/boot/dropped 值及每帧 payload SHA-256，顶层保留 JSONL/raw 文件 SHA-256。
  - **语义与来源分离**：`acceptance_ready` 仍是记录语义判定；`source_consistency.source_consistent` 表示块帧来源连续且同启动；`single_capture_ready` 才要求语义 ready、来源一致、整个 capture lossless、raw（若提供）一致且无 events 重连。原文本模式显式输出 `input_mode=text_semantic_only`、`source_consistency_checked=false`、`single_capture_ready=false`，不再与单次来源通过混淆。新 CLI `--require-single-capture` 仅在至少一块 `single_capture_ready=true` 时返回 0，否则返回 2；无 `--require-*` 时只要求报告生成，但所有判定字段仍在 JSON 中。
  - **事实回放/合成回归**：对 `img/com-reboot-77f0645f-delayed.log.jsonl`（2550 帧，boot `33790347`，sequence 3–2552，498 LOG/41 marker/2011 status，midstream attach）重建 CB-REBS 帧范围 JSONL 行 55–56、sequence 57–58，恢复 `fail=20` 且 `final_failure=unknown`、`acceptance_ready=false`；该块 `source_consistent=true`，但 seq 802 的 `dropped_bytes` 0→84 使全局 `capture_lossless_during_capture=false`、`single_capture_ready=false`。R2.49 两个真实顺序块分帧并插入 marker/status 后，均 `acceptance_ready=true/source_consistent=true/single_capture_ready=true`（含 raw 校验与 sequence wrap/中途接入正例）；跨 boot 的 slot+status 非零混拼保持语义可解析但 `single_boot=false`、`source_consistent=false`、`single_capture_ready=false`。缺失非日志帧、块内 dropped 变化、同 sequence 冲突、乱序、raw 篡改、schema 缺字段、events 重连、块外 dropped 变化均按层级降级且不误报单次来源 ready。相邻完全相同的 in-flight 重放可去重并保留来源一致性。
  - **验证**：`img/ab-runs/r250-uxnl1-capture-20261231/r250-audit.json` 的 `two_orders_frame_ready/real_77f_restores_fail20/cross_boot_mix_rejected_by_source/gap_drop_duplicate_reconnect_rejected/plain_text_semantic_only` 全 true。Windows `test_cheeseburger*.py` 422（9 skipped）、`tests/a540` 383（4 skipped）；Mac 同步后同两组 422（58 skipped）、383（9 skipped）；专项 `test_cheeseburger_cb_rebs_capture.py` 18 项、旧解释器 23 项、`test_unixnu_log.py` 26 项均通过。
  - **边界**：本轮只改主机工具、测试和文档，未改发送端/采集行为/XNU/镜像，未重新打包、未操作手机、未发真实 RPM/SCM/SSR，R3/production 关闭。`boot_id` 只是 producer 会话关联，不是 header/sidecar nonce 比对，也不能防人为伪造；`tools/rpm-trace-probe/R249-SINGLE-RUN-CHECKLIST.md` 已更新为保存 `--raw-output`、`*.log.jsonl`、`*.events.jsonl` 并用 `--require-single-capture` 判定的单次待测清单。

- **R2.51 严格单次验收收尾（仅主机）**：在 R2.50 JSONL 诊断模式之上新增独立 `strict_acceptance` / 块级 `strict_acceptance_ready` / `strict_acceptance_ready_block_count`，并保留原 JSONL-only 诊断兼容性：未提供 raw/events 时 `single_capture_ready` 仍可作诊断，但 `strict_acceptance.ready` 必为 false（`raw_frames_required`、`events_sidecar_missing` 等明确原因）。`cheeseburger_cb_rebs_capture.py` 新 CLI `--require-strict-acceptance` 只有在严格条件全部满足时退出 0，否则向 stderr 输出 `strict acceptance failed: <reasons>` 并退出 2；原 `--require-single-capture` 保留为旧诊断门。
  - **严格条件**：同一启动内恰好一个完整 CB-REBS 报告且语义 `acceptance_ready`；raw 文件必须提供、由实际 `UsbStreamDecoder` 完整消费并与 JSONL 逐帧一致；events 文件必须存在、非空、解析成功、恰好为 `capture-start`→`open`（不要求采集器未生成的 close/end 事件），无 `open-failed`/disconnect/port-changed/resolve/额外 open；事件时间与首帧 `received_at`、帧 `received_at`/`host_ms` 单调性匹配；capture 必须单 boot、sequence 连续、全程无 dropped_bytes/GAP；块 source、raw、events、strict_acceptance 的独立布尔值全部为真。缺 raw/events、空/错 events、多块或额外失败块、跨启动、丢帧、乱序/重置、重复冲突等均非零退出并给出原因。
  - **实测验证**：`img/com-reboot-77f0645f-delayed.log.jsonl` 仍被严格模式拒绝（`fail=20`、全局 dropped_bytes 变化、无 raw，原因列明），JSONL-only 诊断仍可分析；R2.49 两种顺序真实块在带 raw+严格事件正例下 `strict_acceptance.ready=true`、`strict_acceptance_ready_block_count=1`。对应专项覆盖缺 raw、缺/空/错误 events、reconnect、多报告、额外失败块、事件时间先于首帧、同 sequence 冲突、丢帧/乱序、raw 篡改与 CLI 0/2 退出码；旧 `cb_rebs_interpret` 文本模式仍明确 `text_semantic_only`。
  - **清单/产物**：`tools/rpm-trace-probe/R249-SINGLE-RUN-CHECKLIST.md` 已改用 `--require-strict-acceptance`，明确 `log com` 的 `--output`/`--raw-output` 路径及自动生成的 `.jsonl`/`.events.jsonl`、严格 JSON 验收字段和退出码。审计报告 `img/ab-runs/r251-strict-capture-20261231/r251-audit.json` SHA-256 `626b973bf248723f50c1a7fcc9c331ff166ba9d9c95de50dc4e2e88f6c1848f7`，summary 全 true。Windows `test_cheeseburger*.py` 428 项（9 skipped）、`tests/a540` 383 项（4 skipped）；Mac 同步后同两组 428 项（58 skipped）、383 项（9 skipped），R2.51 专项严格验收 24 项与旧解释器 23 项通过。未改发送端/采集器/内核/镜像，未操作手机，未重打包，R3/production 关闭；本轮后没有剩余主机阻断，等待用户明确单次上机指令。


## R2.52（2026-12-31）：R2.48 单次实机定位与可选 NPA 诊断扩展

- **R2.48 实机已执行**：`cheeseburger-r248-A-rebs.img`（`2dbf8170...`）经 `fastboot boot` 单次临时启动成功；180 秒采集期间系统启动到 `SpringBoard`，2915 个心跳样本延续到约 347.4 秒，无 panic/watchdog/900E。CB-REBS 记录完成封存并成功经 DarwinBoot 复制到 XNU：slot `53424552/state=2/events=6/4608 B`，CRC `c2f3791e`，status `SEALED fail=0 efail=0 cb=f darwin=COPIED`，assess 身份/完整性通过，实测回调顺序为 **`npa_before_glink`**。
- **R2.48 暴露的缺口**：NPA BEFORE/AFTER 均为 `fail=8 (ALLOCATION_UNVERIFIED)`，pre/post 计数与 waiter/msg 全是 `0xffffffff`，`allocation_verified=0`，blockers `0x0070c000`。严格判读亦因语义未 ready 和采集截止时 687 B 未完成 UXNL1 尾帧而返回 2；3629 个完整帧与 JSONL 完全一致，尾帧是 sequence 3633 的部分 status 帧（声明 1158 B payload，仅收到 655 B）。因此只能确认回调顺序/交接链路，不能判定队列空、远端复位或 FIFO 独占。
- **R2.52 诊断设计**：新增隔离 `tools/rpm-trace-probe/uefi-r252/`。不改变 4608 B 记录、capture version 1、protocol version 2、CRC、验收或正式门控；只在现有 256 B header 的 148..251 B 未用区写可选 `RPM_EBS_DIAGNOSTICS`（magic `47414944`、version 1）。字段覆盖 gate hits/rejects/last、alloc-hook calls/candidates/rejects/first/mask/blocked/filtered、tracker ready/fail-closed/alloc/next generation/sequence、NPA ok/fail 以及 BEFORE/AFTER 的 token/sample 原始 `FailureReason`。
- **保留原始原因**：`RpmEbsNpaSample` 在把原因折叠成兼容的 `RPM_EBS_FAILURE_*` 前，分别保存 `Token->FailureReason` 与 `Sample.FailureReason`；AFTER 继续复用同一调用栈 token，不重抓、不清零、不放宽所有权检查。诊断对象在 `RpmEbsR239FinishEbs` 内联写入，且位于 CRC seal 之前。
- **XNU/Python**：`CheeseburgerRpmEbs.h` 仅在 `cb-rebs=1` 且诊断 magic/version 有效时追加 `CB-REBS diag-gate ...` 与 `CB-REBS diag-npa ...`；旧记录无诊断时不输出。`cheeseburger_cb_rebs_interpret.py` 将二者解析为可选 `diagnostics`，旧日志判断与 `acceptance_ready`/blockers 不变。
- **隔离产物**：FD `5af11182298af036649887b5aca456c92c0ea8b1542a3b22091c6e37b353d355`（相对 R2.48/R2.41 仅 DxeCore 与 DarwinBoot 两 FFS 改变），DxeCore 360,448 B `116f0bdd...`，内核 `edd331a6...`，payload `01736caa...`，payload kernel `97fb37f6...`，ADT `2e6e781b...`；镜像 `img/ab-runs/r252-npa-diag-20261231/cheeseburger-r252-A-rebs.img`，81,383,424 B，SHA-256 `9c4be0339a69f5387514daa73993617d2f74a2689e8d4fd7706553020deee634`。参数 47 项唯一、993/1024，含 `cufsroot=1 offline-scaler-cpu=1 rd=md0-ufs cb-rebs=1 sheng-data-persist=2`；FVMAIN 仍 8 B free，模板 margin 0 B，R2.48/R2.47/R2.41/R2.32a 回退均保留。
- **验证**：`r252-diag-audit.json` SHA-256 `783365dc51fa31a704526b7bcd35283f0ce8264033262e9379905af7f99934a4`（source/FD/host/ASan+UBSan/reader pipeline/compiled DxeCore 全 true）；`r252-preflight.json` SHA-256 `4b73ff9b64b0791f15f2790d68c44123390ef3733838326ae22260e078e34bc2`（全部 true）。Windows `test_cheeseburger*.py` 436（12 skipped），Mac 同组 436（59 skipped）、`tests/a540` 383（9 skipped）。未再次上机、未刷写、未发真实 RPM/SCM/SSR，R3/production 关闭。
- **下一次上机判读**：优先读 `diag-gate` 判定目标分配是否进入 hook（`cand` 与 `first/mask`）以及 gate code 失败点；读 `diag-npa` 区分 token 捕获失败与样本读取/generation 失败。只有前后快照均合法、context 稳定、tracker 归属验证通过且计数无 unknown 时，才讨论 NPA 队列；`fail=8` 或 unknown 不得当成空队列。


### R2.52 单次实机结果（2026-12-31，已执行）

- 镜像 `cheeseburger-r252-A-rebs.img`（`9c4be033...`）经一次 `fastboot boot` 启动成功。采集到 `SHNGROOT`、`Got boot device`、`launchd`、`Early boot complete`、`SpringBoard`，无 panic/watchdog/900E；180 秒窗口内有 2867 个心跳样本，延续到约 354.5 秒。
- `CB-REBS`：slot `53424552/state=2/events=6/4608 B`，CRC `98fff181/98fff181`；status `SEALED fail=0 efail=0 cb=f rec=2 ev=6 darwin=1 dfail=0 nonce=1bdc8b4330f3635d`；回调顺序仍为 `npa_before_glink`，`alloc=0`，blockers `0070c000`。
- 新诊断给出原始计数：
  - `diag-gate`: `hits=128 rejects=2 last=22 calls=32300 cand=267 rej=139 first=10 mask=00000610 blocked=535 filtered=31498`（`32300 = 535 + 31498 + 267`，候选账目闭合）。
  - `diag-npa`: `ready=1 failclosed=1 alloc=128 allocfail=0 nextgen=129 nextseq=129 ok=0 failed=2 preTok=1 preSample=0 postTok=1 postSample=1`。
- **结论与证据边界**：`FailClosed=1`、`alloc=128`、`nextgen=129` 以及 BEFORE/AFTER 均返回 `TRACKER_NOT_USABLE=1` 都是直接观测；但 R2.52 未导出 `CloseReason`、`LiveCount`、`PeakLive`、`RecordReject`、`DuplicateLive` 或 `EvictedTombstones`。`AllocSuccess` 是累计量，而容量耗尽和成功 128 次后再次登记同一 LIVE 地址都会 latch `FailClosed`，因此旧汇总不能唯一区分两者；“128 项容量写满”是首要假设，不是已唯一证明的根因。无论触发前者还是后者，本次 NPA BEFORE 都因 tracker 不可用而没有进入 sample，AFTER 也复用同一无效 token；`fail=8` 不是队列、远端复位或 FIFO 独占证据。`gate rejects=2/last=22` 是同时存在的次级 gate code 失败。
- 采集来源仍不满足严格模式：`dropped_bytes` 在完整块之后从 0 增到 82、164，raw 尾部有 103 B 未完成 sequence 3864 status 帧；因此严格验收退出 2。但 CB-REBS 块本身位于 sequence 56–57、`dropped_bytes=0`，slot CRC、status、identity 与诊断行一致且可判读；不得把全次采集的丢失/尾部与 CB-REBS 字段完整性混为一谈。
- R2.52 不再重复；后续 R2.53 的增量诊断和隔离容量验证见下节。


## R2.53（2026-12-31）：隔离 512 项 tracker、首个关闭原因、尾部诊断与单次实机

- **旧版复现边界**：从 `f7fbe095` 提取旧头，分别构造“128 个 LIVE 后新地址”和“成功 128 次后重复 LIVE 地址”，以及释放后复用场景；结果保存在 `img/ab-runs/r252-ondevice-20261231-run2/r253-old-tracker-repro.json`。两种 128-LIVE 失败模型都能产生 `alloc_success=128 / fail_closed=1 / 139 rejects` 的旧汇总，证明 R2.52 缺字段不能区分容量与重复活跃地址；这些是按汇总值约束的合成负载，不是对真实地址轨迹的还原。
- **默认行为不变**：`RpmAllocTracker.h` 默认 `RPM_ALLOC_TRACKER_CAPACITY=128`，版本升为 2；新增 `CloseReason`（0 无、1 容量、2 重复 LIVE、3 计数边界）、`LiveCount`、`PeakLive`、`RecordReject`。只复用已经释放的 tombstone，不淘汰 LIVE，不放宽 token/代际或 FailClosed。仅隔离 `tools/rpm-trace-probe/uefi-r253/rpm_ebs_dxe_glue.h` 在包含头前定义容量 512；编译期实测 `sizeof(RPM_ALLOC_ENTRY)=72`、`sizeof(RPM_ALLOC_TRACKER)=36944`，单实例由 `CoreAllocatePool(EfiBootServicesData)` 在 EarlyInit 申请，较 128 项增加 27,648 B 的启动服务数据池占用。
- **不改变记录格式的尾部诊断**：在既有 4608 B 记录中、32 个固定 event 之后且 CRC 之前的未用 252 B 区（偏移 4352，写入 88 B）增加 magic `32524944` / version 1 的 tracker 诊断；与旧 header 诊断并存，CRC 覆盖同一区域，旧记录和旧判读器保持兼容。XNU 仅在 `cb-rebs=1` 且 magic/version 有效时追加 `CB-REBS diag-tracker ...` 与 `CB-REBS diag-life ...`，不改变 acceptance/blockers。
- **主机采集可选有界收尾**：`unixnu log com` 的 `--finish-frame-ms 0..5000`（默认 0）在到达 `--seconds` 截止且已有未完成 UXNL1 帧时，只补当前帧声明的头部与载荷所缺字节，并在有界宽限内停止；不会为继续收尾再开启下一帧。无半帧立即停止。超时、断链、非法长度或 CRC 明确报错并保留全部原始字节，不裁剪、不把尾截断改判 lossless，也不处理中途 `dropped_bytes` 增长。
- **离线审计/测试**：新增 `scripts/cheeseburger_rpm_r253_diag_audit.py`、`scripts/cheeseburger_rpm_r253_package_audit.py`、对应 Windows 测试及 Mac host/ASan-UBSan/reader-pipeline。Mac `test_cheeseburger*.py` 444（60 skipped）、`tests/a540` 383（9 skipped）；Windows 同组 444（15 skipped）、`tests/a540` 383（4 skipped），均通过。`r253-diag-audit.json` SHA-256 `ec0f4c54df00522e5f469f693c5eff8cab67c71e7c5c72095e7b114dad15a227`，source/FD/host/ASan-UBSan/reader pipeline/compiled DxeCore 全 true；实际 DxeCore 指令确认同一 NPA 栈 token 跨回调复用、tracker 诊断先于 CRC seal。
- **隔离产物**：`img/ab-runs/r253-npa-tracker-20261231/`；FD `6dee81f5714a869c490e2e25e481b5df93fd6f12991df7ca4f3fed3644dc03f0`（6,291,456 B，81 模块；相对 R2.52 仅 DxeCore 变化，`0x8000` 区与 DTB 槽不变），DxeCore `ef51258b2a01eef7b05aa83e2c0ebbc35bb9a4de1bc11de41329251e8970b831`（360,448 B）；内核 `4aac7ffecdcdfa23c0ed20e322cf010c115747923d9ba5d3ed344c1ef053ef24`；payload `cb4d88fb289c9db4e0a083c5b893006cf5852da96d319e4bb3761d636c6c56e3`，payload kernel `050f55667586a2257c0217d88b4c6786240df9d52250cb8a9c6a6db8c83c1b52`；ADT `fc2b2cd7cbc47c5a86c97a7a2f7364fc4a7461e1bfe7286376052a3f0e11b46a`；boot `cheeseburger-r253-A-rebs.img`，81,383,824 B，SHA-256 `d321ce925caf23c4b77ef47124d68bdaf24f00dbcc3cea24cd9efc7119560942`。
- **回读/空间**：模板 SHA-256 仍 `ca898a02...`、margin 0 B；payload 反解只含 47 个唯一参数、993/1024（含 `cufsroot=1`、`offline-scaler-cpu=1`、`rd=md0-ufs`、`cb-rebs=1`、`sheng-data-persist=2`），无 W1/BT/GPU/RPM 诊断开关；ADT 的 4608 B capture 与 96 B status 占位均为零，日志节点为 `debug=1/sinks=2/serial=1`；`FVMAIN` 仍 8 B free，`FVMAIN_COMPACT` 4,956,632 B free，镜像未截断、未扩模板。`r253-preflight.json` SHA-256 `149cfa4b33c9f47b81306023bdda40df63b72fd079bc63bd6a22116a6117c2da`，image/FD/FD diff/payload/args/ADT/template/space/pack/fallbacks 全 true。
- **单次实机（2026-12-31，已执行）**：仅一次 `fastboot -s 16149951 boot` 临时启动 R2.53 镜像，进入 XNU 并到达 `SHNGROOT`、`Got boot device`、`launchd`、`Early boot complete`、`SpringBoard`；未见内核 panic、900E 或自动重启回 Android，采集结束时 COM11 仍在。存在与 R2.52 类似的 watchdogd/locationd 用户态进程重复崩溃日志，单列而未当作内核 panic/watchdog timeout。
- **CB-REBS/NPA 实测**：唯一块 `slot=state2/events6/4608 B`，CRC `f8033872/f8033872`，status `SEALED fail=0 efail=0 cb=f rec=2 ev=6 darwin=COPIED dfail=0 nonce=0df7b7035933220f`；`acceptance_ready=true`、`callback_order=npa_before_glink`、`allocation_verified=true`、`blockers=00700000`（远端/最后访问/全局独占仍未观测）。NPA BEFORE/AFTER 均为 `0,0,0,50`、waiter 0、msg 3，preV/postV=1、ctx=1。因而这是有效的 EBS 回调边界局部快照，不是远端复位或 AP FIFO 独占证明。
- **新诊断实测**：`diag-gate hits=257 rejects=2 last=22 calls=32300 cand=267 rej=10 first=10 mask=00000210 blocked=535 filtered=31498`；`diag-npa ready=1 failclosed=0 alloc=257 allocfail=0 nextgen=258 nextseq=258 ok=2 failed=0 preTok=0 preSample=0 postTok=0 postSample=0`；`diag-tracker cap=512 size=36944 ready=1 fc=0 close=0 live=257 peak=257`；`diag-life alloc=257 allocfail=0 recRej=0 free=0 freeUnk=26607 freeDbl=0 reuse=0 evict=0 dup=0 inv=0`。本次 `fc=0/close=0/recRej=0/dup=0/evict=0`，512 项预算内完成 257 个 LIVE 记录；10 个候选在进入 tracker 前因 RA0/gate 被拒，不触发 tracker 关闭，目标 NPA token/sample 均通过。R2.52 的容量与重复 LIVE 歧义在本轮被消除：本次两者均未触发。
- **采集来源（R2.53 当时行为）**：单 boot `48858331`、first seq 3、last seq 4150，共 4148 个 UXNL1 帧（1237 LOG、41 marker、2870 status），全段无 sequence gap、无丢包计数变化、无重连；R2.53 时 `--finish-frame-ms 1500` 完成当前帧后，较大的 read chunk 还带 21 B 的下一帧半头并保留在原始尾部。因此语义判读退出 0，严格来源验收仍退出 2（`raw_frames_not_verified`、`block_source_not_consistent`、`raw_frames_mismatch`）；21 B 是下一帧头，不是 CB-REBS 损坏，也不能为过严格模式而裁剪。R2.99 已将截止收尾改为只读当前帧所缺字节，不再产生这种下一帧半头；历史原始文件不重写。
- **证据**：`img/ab-runs/r253-ondevice-20261231/` 内 `com.raw` SHA-256 `fd9bb9e00fd5fa71d341aff761eb9cde903940517e316f2ad1cdf93cd592f37f`，`com.txt.jsonl` `655c7942f5e464dee070330c42076c6958678d82a86a92bfa048f5d6eb5c8ce9`，`r253-judge.json`/`r253-strict-judge.json` `31cd93e7a750ea128c55320ea25835bba1a58c4d4af9f5c7ae86f0bd11787c80`。本轮不重试 R2.53，R3/production 继续关闭；下一步需基于 00700000 blockers 决定同启动 AP FIFO/前级交接取证，而不是重复本包。

## R2.54（2026-12-31）：AP FIFO 前级/所有者静态固件审计

- **范围/工具**：新增 `scripts/cheeseburger_rpm_r254_owner_audit.py`、`tests/build/test_cheeseburger_rpm_r254_owner_audit.py` 与 `uefi-rpm-r254-owner-audit-20261231.json`。只读取本地 200908 OPS 解出的 `tz.mbn`、`xbl.elf`、`hyp.mbn`、`abl.elf`、`rpm.mbn`；仅用标准库 ELF 加载和最小 AArch64 解码，不连接手机、不映射/写入 RPM 区、不调用 SCM/SSR、不改 R3/production 门。
- **输入与来源**：`boot-artifact-extraction.json` 对 5 个文件均匹配：`tz.mbn` `66fdf707…`、`xbl.elf` `3b36049b…`、`hyp.mbn` `2d5705b9…`、`abl.elf` `e11c6578…`、`rpm.mbn` `3d4a3ba9…`；source OPS 名含 `200908`。这些是包内静态身份，不证明本次运行实际加载了同一份固件。
- **TZ 静态客户端记录**：在 `tz.mbn` VA `0x1c0d46a8`（file `0xea6a8`）找到唯一相邻字 `tz2r=0x747a3272`、`r2tz=0x7232747a`；前一个 8 B 指针指向 ASCII `rpm`。按 4 B 对齐数据字扫描，`ap2r=0x61703272`、`r2ap=0x72326170` 均不存在。这只证明静态记录配置了独立 TZ FIFO 对，不能排除其他特权路径。
- **TZ 条件性共享 TOC 清零路径（新增风险点）**：`0x1c0344c0` 的 `ADRP x8,0x1c106000; LDR x9,[x8,#0x5c8]; STR wzr,[x9]; RET` 通过 `0x1c1065c8` 中的 `0x77ef00` 解析为对共享 RPM TOC 头 4 B 写零；`0x1c03116c` 尾跳到该函数，唯一直接调用在 `0x1c01b97c`，并由 `0x1c01b970` 调用 `0x1c019a7c` 后、`0x1c01b978 cbnz w18` 的“w18==0”分支进入。`0x1c0340a4..0x1c0340c0` 的 TOC 解析段也从同一槽取 `0x77ef00` 并构造 `0x67727430`。**没有证明该分支在正常启动/本次启动执行**；但它足以说明“TZ 静态配置了自己的 FIFO”不能外推为“TZ 绝不触碰共享 AP TOC/索引”。
- **TZ 未知 MMIO helper**：`0x1c04fadc` 将 `w19=5` 并尾跳 `0x1c095010`；后者在 `w0==5` 时用 `movz w8,#0x150000; movk w8,#0xf000` 得到 **`0x0015f000`**，执行 `ldr wzr,[x8]` 后再 `str wzr,[x8]` 并返回。此前摘要把合并值写成 `0xf0015000` 是错的，修正为 `0x15f000`。该地址没有语义命名，也没有执行证据；只能记为未知 MMIO 候选路径。
- **XBL**：结构化 24 B 区域记录在 VA `0x85e59148`（file `0x267768`）为 `base=0x778000,size=0x7000,name="RPM MSG RAM region",file="MSGRAM.BIN"`；另在 file `0xa18da` 找到嵌入式 AddMem 文本 `0x00778000, 0x00008000, "RPM MSG RAM"`。同时存在 `0x7000` 表和 `0x8000` 文本模板的静态差异，不能判定哪条在启动时执行，也不能当作释放/交接记录。
- **HYP**：file `0x2afe0`/`0x2afe8`（VA `0x85837fe0`/`0x85837fe8`）有一对相邻 `0x778000`，位于 5 个 qword 的记录 `[0xf,0x1000,0x778000,0x778000,0x6]` 中；另有 `XPU unlock RPM Regions failed!`、`Failed to map RPM Msg Region to HLOS using VMMap`、`Failed to unmap apps_region buf from HLOS` 等字符串。它们是静态映射/XPU 候选路径，不是执行记录，也不能证明 AP FIFO 最终归属。
- **ABL/RPM**：`abl.elf` 未命中本审计列出的常量/字符串（只作有限静态否定）；`rpm.mbn` 含有 TOC magic、AP 对 `ap2r/r2ap` 和 TZ 对 `tz2r/r2tz`，与分配表一致，只是静态拼图，不能证明运行时独占。
- **结论/门槛**：`tz_static_own_fifo_pair_observed=true`、`tz_conditional_shared_toc_clear_path_present=true`、`xbl_static_rpm_msg_region_descriptor_present=true`、`hyp_rpm_region_mapping_strings_present=true`；但 `tz_runtime_path_execution_proven=false`、`predecessor_exit_proven=false`、`ap_fifo_global_exclusion_proven=false`、`rpm_remote_reset_proven=false`、`same_boot_evidence_generated=false`，所以 `r3_authorized=false`、`production_enabled=false`。R2.53 的局部 NPA 快照只保留为 EBS 边界观察，不用于开放接管。
- **下一步最小外部输入**：同启动的 TZ/XBL/前级退出 trace 或签署的释放记录，能够指出 AP FIFO 索引最后写者并排除上述条件路径；或者经源码审查的 UEFI/GlinkDxe 内部观测（区分 wait cleanup、TX 发布、匹配 APSS 的 cleanup/reset 回复），再加平台对 `[0x778000,0x77f000)` 的访问/所有权证据。没有这些输入时不新增上机探针，不重复 NPA/四索引快照。
- **验证/产物**：`tools/rpm-trace-probe/uefi-rpm-r254-owner-audit-20261231.json`（16,298 B，SHA-256 `1938db650e8f42b526a378ddfcc8ca3e6ee3803c33c5f9d3e63d6f3e4530dcd8`，LF）；Windows R2.54 专项 7/7（含真实 ELF 输入、清零/MMIO/AP ID/XBL 尺寸变异反例）、`test_cheeseburger*.py` 451（15 skipped）、`tests/a540` 383（4 skipped）；Mac 同步后 R2.54 专项 7（5 skipped，缺本地 boot 资产）、`test_cheeseburger*.py` 451（65 skipped）、`tests/a540` 383（9 skipped）全部通过。

## R2.55（2026-12-31）：HYP RPM-online / XPU 解锁候选路径审计

- **范围/产物**：新增 `scripts/cheeseburger_rpm_r255_hyp_path_audit.py`、`tests/build/test_cheeseburger_rpm_r255_hyp_path_audit.py`，生成 `uefi-rpm-r255-hyp-rpm-path-audit-20261231.json`（9,811 B，SHA-256 `a266b023f57716834a0e976524cad46b7946664de0ade95670d236a0a5059e83`）。只读本地 200908 HYP 和 SCM 头文件，无设备/固件执行或写入。
- **SCM ID**：按 `scm_sip_interface.h` 的宏实际求值（不采信可能过期的注释）：`TZ_DUMP_SECURITY_ALLOWS_MEM_DUMP_ID=0x02000310`、`TZ_DUMP_RPM_ONLINE_ID=0x0200030f`。头文件中文档注释存在与宏不一致的旧 `smc_id`，报告记录的是宏求值结果。
- **HYP 候选表**：数据指针对 `[0x85842c70]=0x85840200`、`[0x85842c78]=0x85840458` 界定 25 条 24 B 候选记录。记录 `0x85840230` 含 `0x0200030f -> 0x85814e04`；记录 `0x85840218` 含 `0x32000105 -> 0x85814f80`。表结构、边界、全部 handler 位于可执行段均已校验；但 HYP 可执行代码中未找到到这两个 handler 的直接 `b/bl` 调用，是否经间接表调用仍未证明。
- **`0x85814e04` RPM-online 候选路径**：函数先置 `w21=0x0200030f`，`0x85814e2c` 形成 `w0=0x02000310` 并在 `0x85814e48` 调用 `0x85816788`；随后 `0x85814e68` 复用 `w0=w21`，在 `0x85814e70` 再次调用。第二次调用非零时走向 `0x85814e7c` 的字符串 `Syscall into TZ to Halt and XPU unlock RPM Regions failed!`（VA `0x85833d28`）。这静态对应“先检查内存 dump 权限，再请求 TZ RPM online/halt+unlock”的路径。
- **候选映射块**：`0x85814ebc`、`0x85814ee8`、`0x85814f18` 三次调用 `0x85818e84`；对应失败字符串分别为 `Failed to map RPM Code/Data/Msg Region to HLOS using VMMap`。其中 RPM MSG 描述符在 `0x85814f00..0x85814f14` 构造为栈上三个 qword `[0x6000,0x778000,0x778000]`（即候选尺寸 0x6000、地址 0x778000；不是整段 0x7000）。配套 `0x85814f80` 路径构造 `0x32000105`，并有 `Failed to unmap apps_region buf from HLOS`、`Failed syscall to XPU protect app_region` 两个错误字符串。
- **证据边界**：这是第一个把 HYP 代码、TZ `RPM_ONLINE`/内存 dump SCM ID、XPU 解锁/映射字符串及 `[0x778000]` 描述符连起来的静态链路；但直接调用边不存在，`runtime_execution_proven=false`、`xnu_handoff_proven=false`。接口名称本身是“online dump / make RPM memory available to read without resetting”，不能把它当成正常启动交接已被执行或已被 XNU 接管的证据。
- **结论/门槛**：`hyp_online_rpm_handler_statically_present=true`、`hyp_maps_msg_region_as_0x6000_at_0x778000=true`、`hyp_protect_companion_path_statically_present=true`，但 `direct_call_reachability_proven=false`、`runtime_execution_proven=false`、`predecessor_exit_proven=false`、`ap_fifo_global_exclusion_proven=false`、`r3_authorized=false`、`production_enabled=false`。R2.53 的局部 NPA 快照仍不是全局释放/独占证明。
- **验证**：Windows R2.55 专项 4/4、`test_cheeseburger*.py` 455（15 skipped）、`tests/a540` 383（4 skipped）；Mac 同步后专项 4（2 skipped，缺本地 HYP/头文件）、`test_cheeseburger*.py` 455（67 skipped）、`tests/a540` 383（9 skipped）全部通过。下一项真正能改变判断的输入是：同启动 HYP/TZ trace（确认 0x85814e04 是否执行及何时返回），或经审查的 SMC/HYP 返回路径/平台访问契约；在没有该来源前不再重复静态扫描或添加无判别力探针。

## R2.56（2026-12-31）：TZ RPM-online 分发记录与 handler 形状审计

- **范围/产物**：新增 `scripts/cheeseburger_rpm_r256_tz_dispatch_audit.py`、`tests/build/test_cheeseburger_rpm_r256_tz_dispatch_audit.py`，生成 `uefi-rpm-r256-tz-dispatch-audit-20261231.json`（9,074 B，SHA-256 `deabaccedf2a29490df2cee37f665f9700317450741a2a35267385eefcc2c412`）。只读本地 200908 `tz.mbn` 和 SCM 头文件，无设备/固件执行。
- **TZ 表**：`tz.mbn` VA `0x1c0f8260..0x1c0f8e30` 为 126 条 24 B 记录；两个数据副本 `0x1c108dc8`、`0x1c109488` 均指向该起止对。全部记录 address/stride 与 handler 可执行段校验通过（其中一条记录的 `reserved_or_tag=0x64`，其余 125 条为 0）。
- **关键记录**：
  - `0x0200030f`（TZ_DUMP_RPM_ONLINE_ID）→ handler `0x1c0178fc`；该地址首条指令为 `RET`（`0xd65f03c0`）。
  - `0x02000310`（TZ_DUMP_SECURITY_ALLOWS_MEM_DUMP_ID）→ handler `0x1c019ce0`；入口为非常规 `RET` 的函数。
  - `0x32000105`（HYP XPU-protect 对应 ID）→ handler `0x1c05afbc`；入口为非常规 `RET` 的函数。
- **判读**：HYP 的 `0x85814e04` 路径确实引用了 0x0200030f/0x02000310 对应的 TZ 分发记录，但本包 TZ 的 0x0200030f handler 只是一个直接 `RET`。不能据此判定它是成功 no-op、功能占位还是运行时会走其他路径；TZ dispatcher ABI 和返回值语义未证实，故不能把 R2.55 的 HYP 路径升级为“实际完成 RPM unlock”。`rpm_online_handler_effect_proven=false`，前级退出、AP FIFO 独占、同启动交接证据仍为 false，R3/production 保持关闭。
- **验证**：Windows R2.56 专项 3/3、`test_cheeseburger*.py` 458（15 skipped）、`tests/a540` 383（4 skipped）；Mac 同步后专项 3（2 skipped，缺本地 TZ/头文件）、`test_cheeseburger*.py` 458（69 skipped）、`tests/a540` 383（9 skipped）全部通过。

## R2.57（2026-12-31）：GLINK 交接与 RPM 接管条件重审（仅离线）

- **基线/产物**：以主线 `80cf1ca5` 和 R2.53 真机记录为基线；新增 `scripts/cheeseburger_rpm_r257_takeover_audit.py`、`tests/build/test_cheeseburger_rpm_r257_takeover_audit.py`、`uefi-rpm-r257-takeover-conditions-20261231.json`。报告只读 R2.53 FD/真机判读结果、现有回放夹具和源码，不执行设备动作。R2.53 FD `6dee81f5…` 解出的 `GlinkDxe` 为 49,152 B、SHA-256 `7937a8bb…`、`.text` `a9d8b1b9…`，与 R2.33–R2.36 的 A/验收身份一致。
- **对核心问题的回答**：**不能。** `0x4c18` 的正常返回可由 `0x4cf0` 的 open 失败早退，也可由 `0x4d30` 等待循环完成后落到同一 `0x4d34` 返回块；`EFI_EVENT_NOTIFY` 返回 void。R2.53 的 CB-REBS 只记录 NPA BEFORE/AFTER、callback order/allocation 和 NPA `0,0,0,50`，没有 `glink_open` 返回、`0x4ec0` TX 写索引发布或 `0x5610` 四索引扫描字段。故现有日志无法区分两条路径。
- **GlinkDxe 关键静态链**：注册 thunk `0x1464 -> 0x4c18`；`0x4cec -> glink_open 0x30f0`，`0x4cf0 cbnz w0 -> 0x4d34`；连接等待 `0x4cf4..0x4d08` 无 timeout 且可经 `0x3c68` 进入 `0x5150` poll；`0x4d20 -> glink_txv 0x34b0`，真实发布点是 `0x4ec0 str w17,[x11,#4]`（TX write index）；`0x4d28..0x4d30 -> 0x3d20 -> 0x5610` 四读全零谓词；`0x4d34` 是共同返回块。`0x5610` 没有日志，`0x3d20` 也从未调用 `0x5150`。
- **现有同启动源均不足**：R2.53 CB-REBS 缺 Glink 内部分支；GlinkDxe 私有 ring `image+0x9208..0xaa08` 无 reader/export、128 项回绕且无单调序号；RPM ULog 为原始回绕字节且无 UEFI/DarwinBoot/XNU consumer；R2.54–56 的 TZ/HYP 仅是静态路径。没有可用的同启动 Glink 分支记录。
- **现有主机回放验证**（复用 `cheeseburger_uefi_glink_replay.py` 与既有夹具，未新建另一套模型）：仅 callback 返回得到 `unknown`；open 失败得到 `returned_before_cleanup_tx`；`0x5610` 仅一次全零且无 TX 发布记录时只得到 `single_scan_all_zero_implied`、`implies_stable_zero=false`；动态模型正例仅为 `consistent_with_apss_link_reset_model` 且 `model_only=true`，open 失败、缺 reset writes、清零后写入、跳过 wait 分别被 `early_open_failure`、`missing_reset_writes`、`post_zero_write`、`wait_skipped` 拒绝。完整分支/反例表见报告和计划。
- **接管条件**：前级退出、AP TX write/RX read 端点独占、对端角色与旧会话/远端完成均仍为 unknown；前级需同启动 open/TX/wait/cleanup 记录，AP 端点需 XPU/SMMU/平台 owner 契约，旧会话需同请求/会话绑定的远端 reset/完成或平台等价保证。XNU 本地已有 `gRpmSessionArbiter -> gRpmSessionSlot -> gRpmSharedEntry`、W1/Production 角色隔离、5 s handshake timeout、port close 的 map/IRQ 释放、未知通道数据不改 RX tail；但 `kPredecessorHandoffProven=false`、`kFirmwareGlobalExclusionProven=false` 仍正确阻断运行。
- **参照对照**：LineageOS 9932c9e3 `glink_rpm_native_probe` 在 probe 直接清零 `tx_ch_desc->write_index`/`rx_ch_desc->read_index`，其 `ssr()` 对 RPM 有 `BUG_ON`；Linux v6.12 `glink_rpm_probe` 在 parse TOC 后直接 `writel(0, tx_pipe.head)`/`writel(0, rx_pipe.tail)` 再 probe，未检查前任会话；U-Boot v3 仅在 started 且 glink_ssr announced/opened 后发 `seq=1` 并最多等 100 ms，明确未测试 MSM8998。这些都不能替代本机 UEFI->XNU 同启动交接证据。
- **最小可行实验设计（当前不可执行）**：同启动记录 `0x4cf0` open 返回、`0x4d20/0x4ec0` TX 发布与旧/新 write index、`0x4d30/0x3d20/0x5610` 四读与退出低字节、`0x4d34` 回调返回；若失败即停止，若只证明已发起则不放开全局门。当前缺与 `7937a8bb…` 匹配的 reviewed GLinkLib/GlinkDxe 源码/构建树，或能按 PC/VMID 记录索引访问的平台 XPU/SMMU trace；现有 feed 只有预编译 PE/INF/depex，DxeCore-only wrapper 和内部 ring 均不够。没有这些材料就不制作诊断镜像，不新增实机探针。
- **产物/验证**：`tools/rpm-trace-probe/uefi-rpm-r257-takeover-conditions-20261231.json`（38,510 B，SHA-256 `0562e860eba3237a230e15796ab34ec6893adeee16c7ec82c7805f89e2631fed`，LF）；Windows R2.57 专项 4/4、`test_cheeseburger*.py` 462（15 skipped）、`tests/a540` 383（4 skipped）；Mac 同步后专项 4（1 skipped，缺 R2.53 FD/judge/Lineage 资产）、`test_cheeseburger*.py` 462（70 skipped）、`tests/a540` 383（9 skipped）全部通过。

## R2.58（2026-12-31）：CoreSight / RPM ETM 可行性审查（仅离线）

- **范围/产物**：从 `614829cb`/R2.57 继续，新增 `scripts/cheeseburger_rpm_r258_coresight_audit.py`、`tests/build/test_cheeseburger_rpm_r258_coresight_audit.py` 与 `uefi-rpm-r258-coresight-feasibility-20261231.json`。本报告只读 R2.53 FD、Android/UEFI DTB、已保存内核配置和固定 Q10/Lineage 源码；未改设备代码、固件、内核或镜像，未操作手机、未发 RPM/SCM/SSR，R3/production 保持关闭。
- **UEFI 侧结论**：R2.53 FD 的 78 个 PE 模块中没有任何 PE 含 `coresight` 或 `remote-etm` 驱动字符串；可执行段扫描（848,067 条 ARM64 指令；ADR、ADRP 页、ADRP+ADD、MOVZ/MOVK 覆盖 0x06002000、0x06041000–0x06049000、0x06064000–0x06079000、0x07840000–0x07F50000、0x07B60000–0x07B80000）命中 0。DALSys 只含静态 QDSS 资源/寄存器名称：164 个 QDSS 标识，`QDSS_SOC_DBG` 资源基址 `0x06000000`、长 `0x02000000`，无 CoreSight/remote-ETM 字样；ClockDxe 只有 `/clk/qdss` 与 6 个 `*qdss*` 时钟名字。它们不是 ETM 源、TMC/ETF/ETR 读出、解码器或保留缓冲。
- **实际 UEFI DTB**：FD 中的 Freeform RAW 模块 `25462CDA-221F-47DF-AC1D-259CFAA4E326` 是 49,676 B FDT（body SHA-256 `71bbb30e…`）；452 个节点中有 17 个 CoreSight/ETM/funnel/TMC 节点，全部 `status = disabled`，且没有 `remote-etm` 节点。`DtPlatformDxe` PE 在 RVA `0x44d8` 用 `adr x0,#0x6604` 引用该 FFS GUID 并在 `0x44ec` 调用 `0x4780`；这是数据加载证据，不是 ETM 驱动。
- **Android 侧事实与边界**：`vendor-kernel.dtb`/PVT1 DTB 虽然声明 3 个已启用的 `qcom,coresight-remote-etm` 节点（`modem_etm0`、`audio_etm0`、`rpm_etm0`），但已保存的 `proc_config.gz` 第 4926/4927 行明确为 `# CONFIG_CORESIGHT_SOURCE_ETM4X is not set` 与 `# CONFIG_CORESIGHT_REMOTE_ETM is not set`。固定 LineageOS Kconfig 中 remote ETM 依赖 `MSM_QMI_INTERFACE`；驱动使用 QMI service `0x33`、instance 4、`CORESIGHT_QMI_SET_ETM_REQ_V01 (0x002C)`、5 s 超时，没有 QMI handle 即 `QMI service unavailable`。TMC ETR 的 4 MiB buffer、BAM/DMA 和 CoreSight sysfs 都在 Android 运行时才建立，不能追溯覆盖已经结束的 UEFI EBS 回调，也没有记录的 XNU trace reader/交接。
- **现有 XNU 代码**：`NativeCheeseburgerInput.cpp:2626/2628` 的 QDSS 仅是 W1 的 active/sleep 时钟投票（`0x54415453`）；没有 CoreSight/TMC 源汇、固定 trace buffer、解码器或 EBS 前到 XNU 的保存路径。
- **判决**：现有受支持设施不能覆盖 pre-EBS 两个回调、不能区分 GlinkDxe open 早退与实际 APSS TX 发布、不能独立证明 RPM 远端执行、也不能证明同一 AP FIFO 唯一写者；本分支停止，不制作诊断镜像。R2.59 应优先核对 AP/TZ 端点所有权（AP2R/R2AP 与 TZ2R/R2TZ，以及 XPU/SMMU/VMID 约束）和是否存在独立于 Android 运行时的 pre-EBS 跟踪来源；不得把 Android CoreSight、DEADFEED 或静默当作 XNU 交接证据。
- **验证**：Windows R2.58 专项 4/4、`test_cheeseburger*.py` 466（15 skipped）、`tests/a540` 383（4 skipped）通过；报告 26 项 checks 全通过。脚本、测试、报告明细见仓库同路径文件。
## R2.59（2026-12-31）：AP/TZ RPM 端点归属复核（仅离线）

- **范围/产物**：从 `ccfdafdd` 继续，新增 `scripts/cheeseburger_rpm_r259_endpoint_ownership.py`、`tests/build/test_cheeseburger_rpm_r259_endpoint_ownership.py` 与 `uefi-rpm-r259-ap-tz-endpoint-ownership-20261231.json`（27,426 B，SHA-256 `84fa5dbe5ab3ddaa50e12bb95494216469cfa315f3d10e7e018d001822519b39`）。本轮只聚合 R2.20/R2.21、R2.53、R2.54–R2.58 的既有报告与原始日志，不再扫描 TZ/HYP 二进制，不操作设备、不改代码或门控、不打包、不发 RPM/SCM/SSR，R3/production 保持关闭。
- **核心回答**：**现有证据不能证明正常运行时 TZ RPM 流量使用独立端点。** 静态 RPM allocation/link 表与 TZ 静态记录一致地包含 `tz2r=0x747a3272`、`r2tz=0x7232747a`（host 7，容量 `0x6f8`），且 TZ 候选镜像不含 AP pair 数据字；但这只是 B 级静态一致性。没有 live TZ TOC offset、没有 TZ runtime binding、没有生命周期/清理记录，也没有同启动 writer trace。
- **实测与边界**：A2b23 XNU `CB-WV`（boot_id/hex `0x020d18ad`）在 `t=...` 只记录 `magic=67727430 count=12 tx=200/6f8 rx=900/6f8`，即只观察到 APSS pair (`ap2r`/`r2ap`)；`w1RpmReadToc` 实际读取 256 B（64 word），`readDirectory` 与 `rpmDirectory` 仅保留 APSS pair 并丢弃其余 TOC 项。R2.53 CB-REBS（boot_id `48858331`）是另一次启动，只记录 NPA→GLINK callback order/NPA 队列，没有 TOC/TZ；两次启动不能拼成同启动证明。
- **AP/TZ 端点矩阵**：APSS TX：`0x61703272`，descriptor `0x778200..0x778208`，data `0x778208..0x778900`，AP 写 TX write `0x778204`；APSS RX：`0x72326170`，descriptor `0x778900..0x778908`，data `0x778908..0x779000`，AP 写 RX read `0x778900`；这两项有 A2b23 live TOC + Lineage/XNU 源码共同支持。TZ pair 只有静态 ID/host/size，无 descriptor/data 范围；若未来绑定且沿用同一 GLink FIFO 约定，则 `tz2r` 为 TZ→RPM（TZ 写 TX write、RPM 写 TX read）、`r2tz` 为 RPM→TZ（TZ 写 RX read、RPM 写 RX write），绝对地址均 unknown。
- **仍可能影响 AP 队列/共享状态的情况**：(1) TZ 正常 `rpm_requests` 运行时是否绑定 `tz2r/r2tz` 未证；(2) TZ 通过间接/别名路径写共享 APSS pair 未排除；(3) TZ 候选代码存在 `w18==0` 时对共享 TOC 头 `0x77ef00` 写 4 B 零的条件路径（R2.54，运行时未证）——它不直接写 AP indices，但会影响共享 TOC 元数据；(4) TZ 另有 unknown `0x15f000` read/zero helper（语义未证）；(5) XBL/ABL/HYP/UEFI/XNU predecessor 等其他 AP 侧写者仍未被访问 trace 排除。**GlinkDxe 是否发出清理与 TZ 是否有权写 AP endpoint 是两个独立问题，互不替代。**
- **XNU 前置条件**：`predecessor_exit_proven=false`：没有同启动 last-writer/release 记录，TZ 条件共享 TOC 清写路径仍未归属；`ap_fifo_global_exclusion_proven=false`：静态分离 ID 不能证明运行期不写共享 AP pair，也没有平台/XPU/SMMU 访问合同。R3/production 继续 false。
- **独立 pre-EBS 观测**：现有独立于 Android 的来源只有 R2.53 UEFI CB-REBS（pre-EBS，但无 TOC/TZ）和 A2b23 XNU CB-WV（post-EBS 且仅 AP pair）；R2.58 已确认无 CoreSight/RPM ETM pre-EBS 路径。**未发现可用的独立 pre-EBS TZ/AP FIFO writer 观测来源，本轮不加探针。**
- **最小后续验证（未执行）**：现有 `w1RpmReadToc` 已经读入完整 256 B `words[64]`，未来若另行授权，只读诊断可先记录 12 个未知偏移的 `(id,offset,size)` 条目（不解引用 offset）。这可区分“TZ pair 是 live TOC 中的独立分配”还是“只在候选静态表”；仍需同一 boot 的 TZ runtime binding 或平台/XPU/SMMU writer trace（覆盖 `0x77ef00`、`0x778204`、`0x778900`）才能回答是否实际写 AP 队列；仅 live TOC 分离不能放开 R3。缺的材料及来源已写入报告 `minimal_verification_plan`。
- **验证**：Windows R2.59 专项 6/6、`test_cheeseburger*.py` 472（15 skipped）、`tests/a540` 383（4 skipped）；报告 23/23 checks。未上机、未打包、未修改默认启动或设备代码。