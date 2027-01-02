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

### UFS desktop boot arguments

The default payload includes `cufsroot=1` for `rd=md0-ufs` and
`offline-scaler-cpu=1` for the UFS desktop with `offline-legacy-gop=1`.
No extra CLI arguments are needed. Payload generation checks the merged
arguments. Both `pack-cheeseburger-boot.py` and `verify-cheeseburger-boot.py`
check every XNU entry in the FAT volume. Missing, duplicate or conflicting
required values fail validation. Rebuild an outdated payload before packing.

The 1024-byte DarwinBoot limit includes the terminating NUL. The short
`vsync=60` spelling leaves room for the optional `cufs` diagnostic nonce.
An explicit `--kernel-arg sheng-vsync=VALUE` still replaces that default.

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
wired yet, so hardware capture remains unverified. The board now builds a
read-only A0 DWC3/QUSB2 probe and appends the two Apple USB prelink roots in
`board.toml`; controller enumeration and Apple Mux remain later stages.

Once the device enumerates as a CDC ACM port, install pyserial and run from
PowerShell 7 in the repository root. Replace COM7 with the port shown by
Device Manager and use a new output name for each boot.

```powershell
python ./unixnu log com COM7 --seconds 120 --output live-COM7.log --raw-output live-COM7.bin
python ./unixnu log decode --input live-COM7.bin --output decoded.log
```

## Data seed

The writable Data seed baseline is generated from the current 20G81 OS volume;
it does not depend on the historical H965 diagnostic image. The exact source,
commands and digests are recorded in
`data/20G81-firstinstall-seed.json`. The 40 GiB packed seed is intentionally
not committed (`.dbr` files are ignored), so keep the first-install artifact
after generating it and pass it with `--data-ramdisk`:

```sh
hdiutil attach -readonly -nobrowse -mountpoint /tmp/ios20g81-os \
  /Users/lss/ios16/userdata-analysis-20261215/OS.raw
python3 scripts/make-data-seed.py /tmp/ios20g81-os \
  /Users/lss/ios16/20G81-data-seed/cheeseburger-20G81-firstinstall-3g.dbr \
  --gib 3 --build 20G81
python3 scripts/seed-data-grow.py --gib 40 \
  /Users/lss/ios16/20G81-data-seed/cheeseburger-20G81-firstinstall-3g.dbr \
  /Users/lss/ios16/20G81-data-seed/cheeseburger-20G81-firstinstall-40g.dbr
```

The seed's APFS container UUID is
`E4673FBC-D1C1-4CC6-AA76-B3E92DDC5E5A`, and its Data volume UUID is
`070B0F49-A207-4F38-9742-4BE211E24AA7`. The final packed image is 1,065,152
bytes with SHA-256
`1ac4d9d52cc99e061a4419e4fd87c465b2ef562c18964423f1b527e984653f46`.
