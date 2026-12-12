# CheeseburgerUfs

`CheeseburgerUfs` is the OnePlus 5 (`cheeseburger`, MSM8998) UFS discovery
component.

## Current boundary

The component binds to the real `qcom,msm8998-ufshc` and
`qcom,msm8998-qmp-ufs-phy` platform nodes. It validates their parent-resolved
register windows, maps them with cache inhibited access, and publishes the
physical base and length.

It does not read or write controller registers, power clocks, start the PHY,
allocate DMA, submit UFS commands, identify LUNs, parse GPT or publish
`IOBlockStorageDevice`. A successful probe therefore means only that the
platform resources were found and mapped.

## Next milestones

1. Establish board clock, reset and PHY power ownership.
2. Validate host-controller HCE/HCS state without assuming firmware handoff.
3. Allocate the request/PRDT rings and verify one NOP or READ CAPACITY command.
4. Read known LUN blocks and verify the GPT and `userdata_ios` windows.
5. Only then connect the block-storage and root-mount paths.