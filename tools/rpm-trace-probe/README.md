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
- No standalone `.ko` files are extracted under `img`; the boot ramdisk has no
  modules.  Vendor modules remain inside the OPS/OTA vendor sparse images and
  their vermagic has not been verified.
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
- No matching kernel toolchain for the live device is locally proven:
  package builds used GCC 4.9.x 20150123; Windows has only the project-local
  Zig 0.17.1 helper, and the Mac has Apple clang/ld.lld but no
  aarch64-linux-gnu-gcc or Android kernel toolchain.

`scripts/cheeseburger_android_kernel_baseline_audit.py` reproduces the JSON on
a host that has the external `img/` artifacts.  Before a kernel build, run the
minimal read-only checklist listed in `minimal_readonly_acquisition_when_authorised`
in that JSON on the same boot, with explicit user authorization.  The boot
comparison is exact: read exactly 22,345,000 bytes from offset 0 and compare
raw SHA-256 `283ceff4…`; the whole 64 MiB partition hash and the 4 KiB-padded
OPS hash are different scopes and must be reported separately.

On 2026-12-29 the ADB check returned `16149951 offline`; no live device
metadata was collected.  `probe_build_judgment.build_now` is therefore false:
the build direction is technically valuable (official 4.4.205 source and
patch target files are aligned), but not justified until same-boot boot/config
identity and vendor module/toolchain compatibility are verified.

## Passive trace patch

`lineage-9932c9e3-passive-trace.patch` applies cleanly to the fixed reference
source tree (`git apply --check` covered by host tests).  The two target files
are byte-identical to the official OnePlus Q10 4.4.205 branch at commit
`2103804389449d228b7b1080b99ccdbab7148668`, so the same hunk is the reviewable
draft for that source candidate; it is not yet a claim that the live device
matches it.  It adds only passive tracepoints and does not alter RPM send,
wait, ACK, delete, return, or error behavior:

- `rpm_smd_wait_add(msg_id, delete_on_ack, rc)`: logs the result of
  `msm_rpm_add_wait_list()`, including allocation failure.
- `rpm_smd_send_result(msg_id, msg_size, ret, set, noirq, noack)`: logs the raw
  transport return, so `ret == msg_size` distinguishes an accepted send from a
  short/failed write.
- `rpm_smd_ack_process(msg_id, err, had_entry, matched, delete_on_ack, deleted)`:
  explicit match/delete/errno observation from `msm_rpm_process_ack()`.  Only
  scalar values captured under the spinlock are passed to the trace after
  unlock; the callback entry is never dereferenced after `kfree()`.
- `rpm_smd_glink_rx_filtered(msg_id, err)`: marks the GLINK notify path where
  no wait-list node exists before `msm_rpm_process_ack()` and the packet is
  released without matching/deleting anything.
- `rpm_smd_wait_return(msg_id, rc, path, noirq)`: records WaitAck return paths
  and actual `rc`; path codes are 0 invalid id, 1 sentinel id=1, 2 standalone,
  3 missing entry, 4 waiter/pre-completed, 5 noirq polled completion.

The existing `DEADFEED`/`DEADBEEF` values are not used as proof.  A NoWait
request has no waiter to emit `DEADFEED`; GLINK no-node filtering can be silent in the legacy capture.  Fast replies may be processed on
another CPU before the post-send trace event, so the parser correlates by
same-boot/window `msg_id` and requires only that `wait_add` precedes the ACK;
it does not require `ack_process.ts < send_result.ts`.

## Offline parser

`scripts/cheeseburger_rpm_noack_probe.py` consumes tracefs text emitted by the
patch and classifies each message id:

- NoWait confirmed success/failure requires all of:
  `wait_add(delete_on_ack=1, rc=0)`, accepted `send_result(noack=1,
  ret==msg_size)`, and `ack_process(matched=1, deleted=1, delete_on_ack=1,
  err=<0 or 0>)`; target `err=0` is success, negative errno is failure.
- WaitAck additionally requires matching `wait_return` path/rc.
- `glink_rx_filtered`, `wait_add_failed`, `ack_unmatched_no_waiter`,
  `delete_not_confirmed`, `not_observed`/`ack_not_observed_in_window`,
  duplicate/conflicting events, outside-window and lost/overrun cases remain
  separate non-success outcomes.  Missing an ACK observation is **not**
  called no-ACK.
- Evidence class is explicit: `synthetic_fixture`, `captured_legacy`, or
  `captured_probe`.  Only a captured probe with matching kernel identity and
  complete capture can set `runtime_eligible=true`.
- Capture integrity requires a non-missing, non-empty, fully parsed CPU-stats
  file with all 8 CPU blocks.  Missing stats, blank/malformed stats, incomplete
  CPU blocks, overrun, or any dropped/commit-overrun counter all force
  `capture_incomplete`.  Passing `--lost-events 0` cannot override raw stats;
  a mismatch is reported and remains ineligible.

Example legacy validation:

```text
python scripts/cheeseburger_rpm_noack_probe.py   --legacy-capture-dir ../img/b3e-rpm-trace-20261229   --output tools/rpm-trace-probe/legacy-capture-audit.json
```

The committed legacy audit has 31 candidate transactions (30 B3d BT power +
one unassigned clk2 auxiliary), zero new probe events, zero upgraded
transactions, and `legacy_capture_lacks_probe_fields` for all 31.  Synthetic
tests in `tests/build/test_cheeseburger_rpm_noack_probe.py` exercise success,
fast-ACK ordering, NACK, missing ACK, wait_add failure, filtered RX, duplicate
events, lost events, cross-boot events, and WaitAck return pairing; they are
explicitly not hardware evidence.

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
that older boot.  It was **not read this round** because the ADB target was
offline.  Its content is unknown; it may or may not contain the exact AP FIFO
`0x778000/0x7000`, index `0x778204/0x778900`, owner and release/cleanup
record, and a nonce proving same boot.  The next safe, separately authorized
step is therefore a same-boot read-only `cat /proc/bootloader_log` (with
revised redaction/length handling), not an XNU direct mapping.

If that existing interface lacks the required named FIFO/owner/cleanup fields,
the shortest missing upstream artifact remains a same-boot record or an
independently reviewed security-world/XPU query.  UEFI memory map, empty
queues/indices, pmap state, TZ strings, static XBL/TZ strings, and Android ACK
results are insufficient; R3 stays paused and production remains closed.
