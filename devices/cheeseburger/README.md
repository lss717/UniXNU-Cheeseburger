# UniXNU-cheeseburger

Clean, project-maintained OnePlus 5 (`cheeseburger`, MSM8998) device repository for UniXNU.

## Current target

| Item | Value |
| --- | --- |
| Device | OnePlus 5 / `cheeseburger` |
| SoC | Qualcomm Snapdragon 835 / MSM8998 |
| Userland target | iPhone 8 Plus iOS 16.6.1 / `20G81` |
| OS profile | `ios-16.6.1-20G81` |
| SoC support | `lss717/UniXNU-msm8998-common@8227828e` |
| Firmware | `lss717/edk2-msm8998@f3ca800e`, branch `unixnu-cheeseburger` |
| Root-image partition | `userdata_ios`; do not flash Android's `userdata` |

This repository is a clean scaffold. It intentionally does not copy the DinnerABC device code or claim the previous hardware validation as its own. The previous iOS 16 branch is reference material only.

## Commands

```sh
./unixnu defconfig cheeseburger_defconfig --os ios-16.6.1-20G81
./unixnu fetch
./unixnu status --json
./unixnu tree
./unixnu build firmware
```

`firmware` automatically fetches and builds the pinned EDK2 MSM8998 repository. `--uefi DIR` can still select a local checkout.

## Current limits

- Device-specific XNU patches are not yet added.
- DRAM, UFS, display, input and GPU resources still need measured board data.
- No hardware success is claimed for this clean repository.

## Log capture

The userdata builder reserves the final 32 MiB of `userdata_ios` and reports its
offset in `userdata-root.json`. The flash helper checks that the image ends
before this range. Board-side UFS log writing and USB CDC transmission still
require device integration.

Once the device produces compatible logs, run these commands from PowerShell
7 on Windows. Install pyserial for live COM capture and use the serial shown
by Device Manager. For disk capture, boot Recovery and use the serial shown
by ADB. The tail command reads the partition without writing it.

```powershell
python scripts/cheeseburger-logs.py com COM7 boot.log --seconds 120
python scripts/cheeseburger-logs.py tail --serial DEVICE --raw-output ring.bin ring.log
python scripts/cheeseburger-logs.py tail --input ring.bin ring-offline.log
```
