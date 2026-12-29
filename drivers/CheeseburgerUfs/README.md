# CheeseburgerUfs

OnePlus 5 (`cheeseburger`, MSM8998) UFS discovery, read-only block media and
bounded warm-link diagnostic transport.

## Interfaces

- `CheeseburgerUfs` (`IOBlockStorageDevice`) binds only to
  `qcom,msm8998-ufshc` and `qcom,msm8998-qmp-ufs-phy`.
- `cheeseburger_ufs_controller_window()` and
  `cheeseburger_ufs_phy_window()` publish mapped physical windows.
- `cheeseburger_topology_return_stage` is set in the ordinary XNU control flow
  immediately after `ml_parse_cpu_topology()` returns.

## Read-only root media

`cufsroot=1` runs the controller transport bring-up, validates READ CAPACITY(10)
on LUN 0, requires 4096-byte logical blocks, and publishes the whole LUN 0 as a
write-protected `IOBlockStorageDevice` after `registerService()`. The block
size is 4096 bytes; `doAsyncReadWrite()` accepts `kIODirectionIn` only and
chunks requests into up to 32-block READ(10) commands. No SCSI WRITE(10) is
issued by this path. IOStorageFamily can then instantiate `IOBlockStorageDriver`,
`IOGUIDPartitionScheme` and the APFS provider chain. The pinned
`IOBlockStorageDevice` imports are in
`scripts/data/ios16-20g81-storage-bindings.S` and target the 20G81 prelinked
`IOStorageFamily` addresses; actual hardware I/O and root mounting remain
separate verification levels.

`root-probe-panic=1` is the optional positive checkpoint after `bsd_init` sets
the root vnode: its panic text records the mounted filesystem, device and UUID.

## Diagnostic challenge/response

The UFS writer is disabled unless the diagnostic boot arguments are present:

```text
cufs=<32 lowercase-or-uppercase hex>
```

When enabled, the controller-start path completes a NOP OUT, reads the exact
4096-byte challenge at LBA 29763578 through LUN 0, and validates the record
checksum, nonce, device and partition names, controller window
`0x1da4000/0x2500`, partition bounds, tail bounds, LBA and block size. A failed
check performs no write. A valid challenge is replaced by a `CBRESP01` record
containing the challenge checksum and nonce, the compiled source revision, the
writer-executed bit and the current `cheeseburger_topology_return_stage` value.
The driver rereads the response with READ(10).

The response stage is meaningful even when it is zero: a zero stage proves the
writer ran but does not prove that topology parsing returned. The `TOPO` stage
is positive evidence only when it appears in an independently read response.
Tests use the separately qualified final block of `userdata_ios`, outside the
current root image, and never write GPT, the filesystem or another partition.
This opt-in diagnostic is not a log persistence path; the image builder does
not reserve a log tail.

## Read-only diagnostic

`cufsro=1` runs a read-only transport check on the controller node: bring up the
private UTRL/UCD/DMA queue, NOP OUT, SCSI READ CAPACITY(10) on LUN 0, then
READ(10) of LBA 0 (protective MBR) and LBA 1 (primary GPT header). It never
issues WRITE(10). The results are reported through `panic()`
(`CUFSRO st=<flags> last=<last LBA> blk=<block bytes> fnv0=<FNV-1a of LBA0> fnv1=<FNV-1a of LBA1>`)
so an instrumented panic screen can show them. `st` bits: 1 READ CAPACITY ok,
2 READ LBA0 ok, 4 READ LBA1 ok.

## Audited modem firmware profiles

The A3 strict verifier uses an explicit, build-time fixed manifest and never
adopts a manifest from live reads. Two stock profiles are retained:

- `201203` / AM baseline: canonical segment manifest SHA-256
  `419f45b577a32858241e786d43428580497cc579c866a130648842e70eda8448`,
  25 files, 56,674,085 bytes. It is preserved in
  `CheeseburgerModemManifest201203.h` and the matching diagnostic reference
  in `CheeseburgerModemInspect201203.h`.
- `200908` / active device profile: canonical segment manifest SHA-256
  `564a5b256090ad427c74125999af718961ae1f7fe7091331f768ebd544823fe0`,
  25 files, 56,674,141 bytes, largest file 18,860,848 bytes. It is generated
  into `CheeseburgerModemManifest.h` from the audited OEM
  `cheeseburger_23_O.01_200908_repack.zip` rescue OPS. The extracted
  `NON-HLOS.bin` is 111,333,376 bytes with SHA-256
  `6cc74aaddfa22b93e7742245e2b3b3e0425a476dd3f3dac7ddcc26aa84ef50de`;
  `MODEM.MDT` is 8,412 bytes with SHA-256
  `1f1161b535c3697f87637b21f5b4f6d5f161607909dad357d752eea18cc8ac68`.
  `MODEM.B14` is 1,188 bytes (PH14 filesz/memsz 1,188) and `MODEM.B17` is
  15,683,641 bytes (PH17 memsz 31,154,176).

The 200908 profile was accepted only after the live read-only inventory
matched the rescue image on all 30 targets for size, SHA-256 and first
cluster, and all 30 live MDT program headers matched the rescue MDT exactly.
The strict path remains default-off (`cufsmodemverify=1`), reads only through
the bounded LUN 4 path, and performs no write, SCM call, 112 MiB sharing or
Q6 start. The strict A3 verifier (`cufsmodemverify=1`) uses 4 metadata
commands / 17 blocks plus 25 file reads / 3,474 commands / 13,896 blocks:
**3,478 SCSI commands and 13,913 blocks** total, and logs
`CUFSMODVFY start files=25 bytes=56674141 ...`. The separate supplemental
inventory (`cufsmodeminspect=1`) also reads MBA/MDT/B00/B01/WLANMDSP and uses
**3,703 commands / 14,813 blocks** total (3,699 file reads plus 4 metadata
reads). Those two counters must not be interchanged.

### Live inventory and strict-A3 image status

The one-shot `923d3616` inventory boot completed without a structural or I/O
failure: `CUFSMODINV done ok=1 stage=0 read=30/30 unread=0 ... reads=3703
blocks=14813 ... ph14-filesz=1188 ph14-memsz=1188 mdt-concat-ok=1 failed=0`.
Against the old `201203` manifest it reported the two known length differences
(`MODEM.B14`, `MODEM.B17`) and 19 digest differences. Six serial lines split by
`tx=` heartbeat interleaving were normalized without dropping bytes; after that
all 30 live target lengths, SHA-256 values and first clusters matched the
200908 rescue image, and all 30 live MDT program headers matched its MDT.
The 300-second capture ended at heartbeat 4692 / 380.458 s; 4,687 heartbeats
were captured (IDs 6, 30, 700 and 710 were lost during serial bursts), all
observed heartbeats remained `stage=18 err=0`, `ui=stg=11`, `live=1/1`, with
`Data store mode=2`, and there were no panic, 900E or UFS timeout/reset events.

A strict A3 image was then built from commit
`02356eca2ea6c793e83f8eea410214e2e8fe6bf0` against the 200908 manifest. It is
81,383,424 bytes with SHA-256
`a4e3fcd47c9dae4fab4fc657170b479af342831a6e3938dc944650ea39a19497`; payload
`506ff63db80f6b1d8875953eb995b61325ee996c2465f7a28601a57fe79eb4eb`,
embedded kernel `6c80ad34032cb52a7ed82fecb5634c8009673f48acb8c14a107cc9083d9d1164`,
ADT `71f2f99946c20387a85787c18536ad84c72abec554addd128ce191a1aea60c34`,
trust cache `b49eef61b3ef588c35bd0fdde4b359cd29f0ba25399e440e3ba0dad34ba87290`,
and firmware `0e2a5d3e3a1fd402b37dccb84e6e7bce3d9a15ff426c139b39cfddc3b0220f86`.
Payload/kernel/ADT/trust verification is all true and the command line is
1,018 B + NUL = 1,019/1,024 bytes with `cufsroot=1`, `offline-scaler-cpu=1`,
`cufsmodem=1`, `cufsmodemverify=1`, no `w1=`. The strict image was booted
once from fastboot on 2026-12-27 (`fastboot` returned 0 in 4.434 s; no
flash/erase/write was performed). All 25 segment
records logged `hash=1`, followed by `CUFSMODVFY done ok=1 stage=0 files=25/25
bytes=56674141 reads=3478 blocks=13913 us=1584263 peak=18910000 failed=0
reason=ok`; the 3,474 file reads plus 4 metadata reads account for the total.

A 300 s COM11 capture then recorded 4,663 heartbeats spanning IDs 2..4666
(only IDs 6 and 1413 were absent during dense output bursts); every captured
heartbeat had `stage=18 err=0`, and the last state was `cpu=on=8`,
`ui=stg=11`, `live=1/1/1080x1920`, with both SHNGROOT windows published and
`Data store mode=2`. There were zero panic, 900E, UFS timeout/reset, verifier
failure or unread events. This completes the read-only A3 verification for the
200908 profile; A4 remains a separate review and was not entered.
