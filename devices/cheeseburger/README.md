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

The target uses a live USB CDC ACM log channel only. It does not reserve a log
tail or persistent storage window in `userdata_ios`; logging configuration is
passed to the kernel through `/chosen/unixnu-log`. The bounded memory ring and
`UXNL1` framing live in `kits/UniXNULog/`. The MSM8998 USB CDC sender is not
wired yet, so hardware capture remains unverified.

Once the device enumerates as a CDC ACM port, install pyserial and run from
PowerShell 7 in the repository root. Replace COM7 with the port shown by
Device Manager and use a new output name for each boot.

```powershell
python ./unixnu log com COM7 --seconds 120 --output live-COM7.log --raw-output live-COM7.bin
python ./unixnu log decode --input live-COM7.bin --output decoded.log
```
