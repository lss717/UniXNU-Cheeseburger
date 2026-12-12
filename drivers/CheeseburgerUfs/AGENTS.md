# Agent instructions

## Responsibility

Maintain minimal MSM8998 UFS platform discovery for OnePlus 5.

## Required reading

1. Read this component's README, the UniXNU UFS porting guide, and the MSM8998
   device tree.
2. Read the selected XNU storage interfaces before adding block publication.
3. Keep controller discovery separate from link readiness, command completion,
   GPT interpretation and root-mount claims.
4. Do not copy H965/DinnerABC source or diagnostic scaffolding. Measured values
   may be reused only after independent validation against this hardware.
5. Add hardware support only with a board resource, implementation and evidence.

## Build and verification

Run `build-arm-driver.py CheeseburgerUfs` after kernel preparation. Confirm the
archive and linked object, then verify each hardware milestone independently.
