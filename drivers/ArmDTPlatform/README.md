# ArmDTPlatform

Device-tree platform expert.

used by the sheng port for its device tree.

Build and interface details: [documentation](https://unixnu.com/reference/components). Component sources and dependencies: [catalog](https://unixnu.com/reference/components).

## Optional PSCI halt/restart

A platform can opt in with the root device-tree property
`unixnu,psci-halt-restart = <1>`. After the normal XNU shutdown notifications
complete, the platform expert calls PSCI `SYSTEM_RESET` for `kPERestartCPU` or
`SYSTEM_OFF` for `kPEHaltCPU`, using the `/psci` node's `smc` or `hvc` method
after validating `PSCI_VERSION`. It registers only when `PE_halt_restart` is
still null, so an existing platform handler and panic-restart behavior are
preserved. Boards without the property are unchanged.
