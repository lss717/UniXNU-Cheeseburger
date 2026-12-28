# GPU-A2b.26: RPM boot-handoff and firmware-exclusion evidence audit

Status: offline source/firmware audit, capture-core implementation and host
regression only.  No image was built or entered, no device was accessed, and no
RPM/PMIC/voltage/clock/reset/Wi-Fi/Data operation was performed.

> **A2b.27 correction:** the `UniXNULib/Inject.c` application-side capture described below was not on the cheeseburger handoff path.  `loader = "firmware"` leaves `Entry->Dtb == NULL` before `UniXNUPrepareDeviceTree`, and DarwinBoot rejects a non-null `Request->DeviceTree` and reads the payload `.adt` file.  A2b27 removes that dead capture, adds the 184-byte ADT placeholder to `board.toml`, and records the same-boot UEFI map in DarwinBoot immediately before `ExitBootServices`.  The target was also corrected from XBL's `0x8000` reservation to the active PVT1 `0x7000` msgram (`TOC 0x6f00`).  See `A540-GPU-A2B27-RPM-BOOT-CHAIN-AND-RING.md`.

## Question and result

The two remaining gates in `CheeseburgerGpuA2B24Core.h` are independent:

- `predecessor_handoff_proven`: did the previous AP-side controller explicitly
  release the RPM message-RAM queue and become quiescent?
- `firmware_global_exclusion_proven`: is it proven that no other firmware or
  security-world client can use the same logical `rpm_requests` queue?

Neither proof exists in the fixed boot artifacts or in the XNU source.  The
audit therefore keeps both constants false:

```text
predecessor_handoff_proven       = false
firmware_global_exclusion_proven = false
xnu_single_owner_claim_ready     = true   (XNU-local W1/RPM entry exclusion only)
```

### XBL: bootloader load and fixed address plan are not an owner record

`img/a7-boot-handoff-20261228/extracted-boot/xbl.elf` contains:

- `"RPM Image Loaded, Delta"` at file offset `0x55cc` (21964)
- `"rpm_buffer_addr"` at `0xbc19` and `0xde44`
- the memory-map line `0x00778000, 0x00008000, "RPM MSG RAM"` at `0xa18da`
  (661722)

This proves that the matching XBL revision loads RPM firmware and knows the
PVT1 message-RAM aperture `0x778000 + 0x8000`.  It does not contain an
AP-side predecessor release record, a quiescent barrier, or a current-boot
owner identity.  The fixed resource-map string is descriptive only.

### ABL and vendor UEFI: no usable owner proof

The matching `abl.elf` has no `rpm_requests`, `RPM Image Loaded` or
`rpm_buffer_addr` string.  That is a useful negative screen, not proof that
opaque code cannot reach the queue.

The vendor UEFI image (`MSM8998PKG_UEFI-al.fd`) has a small ASCII count for
`RPM`/`SMEM`, but its compressed/opaque drivers are not ownership evidence.
UniXNU's own UEFI package had no RPM queue access before this round.  Absence
from the INI/source tree and a string scan cannot exclude an unrelated vendor
DXE client.

### TZ: a concrete competing-client risk

The matching `tz.mbn` contains both `rpm` and `rpm_requests`.  A pure-Python
AArch64 instruction scan resolves actual ADRP+ADD pairs in executable code:

- `rpm_requests` at `0x1c03b8e8`
- `rpm` at `0x1c03b8ec` and `0x1c03ba18`

The references are in one small code region and sit next to callback-table
setup in the same secure-world image.  This is a possible secure-world RPM
client, not proof that the path executes on every boot.  It is nevertheless
enough to reject any claim of global exclusion: no protocol-level award,
enumeration-complete record, or firmware quiescence proof has been observed.

### XNU and historical logs

The GPU branch contains one shared `w1RpmOwnerSession`, `W1RpmAccessScope`, and
`claimExclusiveAccess()` to stop local W1/RPM entry points from racing each
other.  That is XNU-local exclusion, not firmware peer exclusion.

The accepted A2b.23 COM log shows real `VERSION`/`OPEN` peer ACKs, and the
older Android dmesg shows Linux probing `msm_rpm_dev_probe`/`rpm_requests`.
Both are real historical observations, but neither is same-boot ownership or
handoff evidence.  The A2b.23 run also does not prove that another reader was
not active during the handshake.

## New same-boot observation implemented in this round

The earliest safe UEFI observation point is before `ExitBootServices`, where
`gBS->GetMemoryMap()` is available without touching the RPM aperture.  The
new `CaptureRpmBootObservation()` in
`package/UniXNUPkg/Library/UniXNULib/Inject.c`:

- runs while the final DTB is being prepared;
- performs only `GetMemoryMap` and `FdtSetProp`;
- records descriptors overlapping `0x00778000 + 0x8000` in a fixed 184-byte
  little-endian record with CRC32;
- writes it to `/chosen/unixnu,rpm-boot-observation-v1`;
- logs `status`, descriptor count, match count, overflow and exact-match flag.

The record contains base, size, UEFI attributes, type and flags for at most four
overlapping descriptors.  A status other than `captured`, an overflow, or a
missing covering descriptor fails the observation.  It never records a claim
that the region is owned by XNU.

XNU replays it through `CheeseburgerGpuA2B26Core.h`:
`parseObservation()` validates magic/version/size/CRC/counts/target and
`assessHandoff()` produces separate region, predecessor and firmware blockers.
The runtime adapter `CheeseburgerGpuA2B26.h` is default-off, requires
`cb-gpu-a2b26=1`, explicit `w1=0`, exact debug/serial log policy, correct board
identity, and mutex with sibling probes.  It logs `CB-GA2B26` lines and ends
with `fdt=1 mmio=0 writes=0 vote=0`.

This is a new observation, but it only narrows the memory-map question.  It
cannot set either global gate.  A future single test invocation can confirm
whether the same-boot UEFI map covers `0x778000+0x8000` and whether the record
parses cleanly; it must not open the RPM queue.

## Minimal validation sequence after the offline work

1. Build/run one default-off `cb-gpu-a2b26=1 w1=0` debug+serial image only
   when explicitly authorized.  Expect the UEFI `rpm-obs:` line and the
   `CB-GA2B26` replay with `pred=0 global=0`.
2. Require `captured`, covering descriptor, no overflow and matching target
   base/size.  A missing/vendor-only result leaves the region unproven.
3. Obtain a separate predecessor release/quiescence record from the actual
   controller handoff path before changing `predecessor_handoff_proven`.
4. Enumerate TZ/other firmware clients and obtain a protocol-level single-owner
   grant before changing `firmware_global_exclusion_proven`.  The TZ
   `rpm_requests` code reference must be resolved first.
5. Never infer either proof from `w1=0`, an empty queue, historical ACKs,
   `UEFI` memory type, or a successful parse.

## Files and reproducible audit

- `tools/a540/a2b26_rpm_handoff_audit.py`
- `tools/a540/evidence/20g81-a2b26-rpm-handoff-audit.json`
- `drivers/CheeseburgerInput/CheeseburgerGpuA2B26Core.h`
- `drivers/CheeseburgerInput/CheeseburgerGpuA2B26.h`
- `tests/macos/cheeseburger_gpu_a2b26_core.cpp`
- `tests/a540/test_cheeseburger_gpu_a2b26.py`

The audit records SHA-256 hashes for XBL, ABL, TZ, the vendor UEFI image and
the A2b.23 COM log.  Re-running it reproduces the same descriptor-free static
result and the same closed gates; it has no hardware path.
