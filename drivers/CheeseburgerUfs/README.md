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
