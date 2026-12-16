# CheeseburgerUfs

`CheeseburgerUfs` binds to the OnePlus 5 (`cheeseburger`, MSM8998)
`qcom,msm8998-ufshc` and `qcom,msm8998-qmp-ufs-phy` resources and publishes
their measured register windows.

## Read-only root media

With `cufsroot=1`, the controller path brings up the private UTRL/UCD/DMA queue,
validates READ CAPACITY(10) on LUN 0 (4096-byte logical blocks) and publishes
the whole LUN 0 as a write-protected `IOBlockStorageDevice`. `doAsyncReadWrite()`
accepts only `kIODirectionIn` and chunks requests into up to 32-block READ(10)
commands; no SCSI WRITE(10) is issued. IOStorageFamily can then construct the
block storage driver, GUID partition scheme and APFS provider chain, allowing
`/chosen/root-matching` (`IOMedia` property `UUID`) to select the APFS System
volume. The driver's `IOBlockStorageDevice` imports are bound to the pinned
20G81 prelinked `IOStorageFamily` addresses in
`scripts/data/ios16-20g81-storage-bindings.S`; static ABI checks do not replace
actual hardware I/O or root-mount verification.

`cufsro=1` remains the read-only transport diagnostic: it reports READ
CAPACITY(10) and READ(10) of LBA 0/1 through the instrumented panic screen.

## Diagnostic transport

The warm-link diagnostic is gated by
`cufs=<32 hex>`. It uses LUN 0
with 4096-byte logical blocks. The only writable target is the final block of
the fixed `userdata_ios` partition at absolute LBA 29763578, outside the
current root image. This opt-in diagnostic is not a log persistence path and
the image builder does not reserve a log tail.

Before writing, XNU reads all 4096 bytes and validates the challenge checksum,
nonce supplied through the boot argument, target device and partition names,
UFS controller window, partition and tail bounds, LBA and block size. A rejected
challenge leaves the block unchanged. A matching challenge is replaced by a
`CBRESP01` response containing the source revision, challenge checksum, writer
bit and the shared `cheeseburger_topology_return_stage` value. XNU then rereads
and compares the response.

`cheeseburger_topology_return_stage` is written only by ordinary control flow
after `ml_parse_cpu_topology()` returns. A response with stage zero proves that
the writer ran but not that topology parsing returned. A response carrying the
`TOPO` stage is positive evidence only after an independent recovery readback;
an unchanged challenge remains inconclusive because the UFS writer starts late
in IOKit.
