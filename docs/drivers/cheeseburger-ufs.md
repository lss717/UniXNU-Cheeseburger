# CheeseburgerUfs

`CheeseburgerUfs` binds to the OnePlus 5 (`cheeseburger`, MSM8998)
`qcom,msm8998-ufshc` and `qcom,msm8998-qmp-ufs-phy` resources and publishes
their measured register windows.

## Diagnostic transport

The warm-link diagnostic is gated by
`cheeseburger-ufs-challenge=1 cheeseburger-ufs-nonce=<32 hex>`. It uses LUN 0
with 4096-byte logical blocks. The only writable target is the ring-external
final block of the 32 MiB `userdata_ios` SHLOG reservation at absolute LBA
29763578.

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

This qualification does not publish `IOBlockStorageDevice` or claim root
storage support.
