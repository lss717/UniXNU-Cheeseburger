# CheeseburgerUfs

Minimal MSM8998 UFS platform discovery for the OnePlus 5 (`cheeseburger`).

This component currently validates and maps the UFS host and PHY register
windows from the real `IOPlatformDevice` resources. It performs no register
access, no DMA, no command submission and does not publish a block device or
claim root storage support.

## Interfaces

- `CheeseburgerUfs` (`IOService`): binds only to
  `qcom,msm8998-ufshc` and `qcom,msm8998-qmp-ufs-phy`.
- `cheeseburger_ufs_controller_window()`: returns the mapped host window after
  successful discovery.
- `cheeseburger_ufs_phy_window()`: returns the mapped PHY window after
  successful discovery.

The next layer must add clocks, PHY/link initialization, DMA ownership,
command-queue completion and measured LUN/GPT reads before exposing storage.
