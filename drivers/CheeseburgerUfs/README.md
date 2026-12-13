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
cheeseburger-ufs-challenge=1 cheeseburger-ufs-nonce=<32 lowercase-or-uppercase hex>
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
