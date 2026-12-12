# OnePlus 5 device repository

This directory owns only board-specific information for the OnePlus 5.

- Keep common MSM8998 resources in `lss717/UniXNU-msm8998-common`.
- Keep generic boot and driver implementations in the main UniXNU tree.
- Do not copy code from DinnerABC/UniXNU-cheeseburger, including its `HANDOFF.md`, rebuild trees, firmware snapshots or diagnostic scaffolding.
- The `ios-16.7.16` branch of that repository is reference material only; re- implement and independently verify any value taken from it.
- Do not claim hardware support without a board resource, implementation and evidence.
- H965/DinnerABC images and logs are black-box behavioral evidence only. Reuse measured values such as boot arguments, UUIDs or hashes only after validating them against the current kernel; do not copy their source structure, drivers, patches or diagnostic scaffolds.
