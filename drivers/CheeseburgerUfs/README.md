# CheeseburgerUfs

OnePlus 5 (`cheeseburger`, MSM8998) UFS discovery and bounded warm-link
diagnostic transport.

## Interfaces

- `CheeseburgerUfs` (`IOService`) binds only to `qcom,msm8998-ufshc` and
  `qcom,msm8998-qmp-ufs-phy`.
- `cheeseburger_ufs_controller_window()` and
  `cheeseburger_ufs_phy_window()` publish mapped physical windows.
- `cheeseburger_topology_return_stage` is set in the ordinary XNU control flow
  immediately after `ml_parse_cpu_topology()` returns.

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

This diagnostic does not publish an `IOBlockStorageDevice` and does not claim
root-storage support. Tests use the separately qualified, ring-external
reserved tail block and never write GPT, the filesystem or another partition.

## Read-only diagnostic

`cufsro=1` runs a read-only transport check on the controller node: bring up the
private UTLR/UCD/DMA queue, NOP OUT, SCSI READ CAPACITY(10) on LUN 0, then
READ(10) of LBA 0 (protective MBR) and LBA 1 (primary GPT header). It never
issues WRITE(10). The results are reported through `panic()`
(`CUFSRO st=<flags> last=<last LBA> blk=<block bytes> fnv0=<FNV-1a of LBA0> fnv1=<FNV-1a of LBA1>`)
so an instrumented panic screen can show them. `st` bits: 1 READ CAPACITY ok,
2 READ LBA0 ok, 4 READ LBA1 ok.
