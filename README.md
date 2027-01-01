<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg">
    <img alt="UniXNU" src="assets/logo-light.svg" width="200">
  </picture>
</p>

<p align="center">
  <a href="https://unixnu.com"><img alt="Documentation" src="https://img.shields.io/badge/docs-unixnu.com-2A5BD7?logo=readthedocs&logoColor=white"></a>
  <a href="https://t.me/unixnu"><img alt="Telegram" src="https://img.shields.io/badge/Telegram-@unixnu-26A5E4?logo=telegram&logoColor=white"></a>
  <a href="https://qun.qq.com/universal-share/share?ac=1&authKey=Pubz23DOCY76nxjlGuSms2zesk4jRvas4zrXJRYk7omf7CprXbGQigLEI%2BCoYR8D&busi_data=eyJncm91cENvZGUiOiIxMTI2MTE2NzU5IiwidG9rZW4iOiJwSHJsUDN1UnN2Vi8yM210TjJRbzBIcERmcUpyOS9lb0hHVVpadWdvVFdScVpSYUFLT1YzTk5TWC9mN2xWYmtIIiwidWluIjoiMzE1MTEwOTc0MSJ9&data=_cJgr-jX9yJ2-GXwVjRN5FOhDyk5B-HAfIk5LSunbW_XkkmKqNXbpH33wzP93J0p9DI1fbjgBUrUfTVhwDcxjg&svctype=4&tempid=h5_group_info"><img alt="QQ Group" src="https://img.shields.io/badge/QQ%20Group-join-12B7F5?logo=qq&logoColor=white"></a>
  <a href="https://x.com/UniXNU_new"><img alt="X" src="https://img.shields.io/badge/X-@UniXNU__new-000000?logo=x&logoColor=white"></a>
</p>

<p align="center">
  English | <a href="README.zh-CN.md">简体中文</a>
</p>

# UniXNU

> **Migration notice:** Update your device repository for shared SoC support and canonical component names. Follow the [migration guide](https://unixnu.com/porting/migration).

An independent project to run iOS and macOS on non-Apple ARM64 hardware through UEFI. Like OpenCore, UniXNU is a general UEFI environment and driver loading system: it loads the drivers a device needs and boots the OS through a common UEFI layer. The current default target is the OnePlus 5 (cheeseburger, MSM8998) with the iPhone 8 Plus iOS 16.6.1 (20G81) userland.

UniXNU provides shared build tools, ARM64 support, OS profiles and reusable components for ports across SoCs and devices. SoC repositories supply common platform support, and device repositories supply board configuration and hardware integration.

**Current target:** OnePlus 5 / cheeseburger / MSM8998, using the iPhone 8 Plus iOS 16.6.1 (20G81) userland and the A540 GPU bring-up path.

Documentation: [unixnu.com](https://unixnu.com). Start with [Port a device](https://unixnu.com/porting/) or [Build and boot](https://unixnu.com/building).

## Repositories

| Repository | Contents |
| --- | --- |
| [UniXNU-Cheeseburger](https://github.com/lss717/UniXNU-Cheeseburger) | Build tools, component catalog and source, ARM64 support, OS profiles, UEFI package, documentation |
| `devices/cheeseburger/` | OnePlus 5 board configuration, DTS, packaging and device-specific runtime work, maintained in this repository |
| [UniXNU-msm8998-common](https://github.com/lss717/UniXNU-msm8998-common) | External MSM8998 SoC support pinned to `8227828eb1706b51aea9762bd46006328d91db26` |
| [edk2-msm8998](https://github.com/lss717/edk2-msm8998) | External MSM8998 UEFI backend for cheeseburger, pinned to `f3ca800eaf67a0450ee3445560da463cc0eab05c` on `unixnu-cheeseburger` |

The main repository contains both its component sources and the OnePlus 5 device tree directly. MSM8998 UEFI integration remains a separate input. The default CI target is `devices/cheeseburger` with `cheeseburger_defconfig` and OS profile `ios-16.6.1-20G81`. The root image targets the dedicated `userdata_ios` partition; Android's original `userdata` partition is left untouched.

## Porting progress

| Feature | Status | Completion date |
| --- | --- | --- |
| UEFI boot and XNU kernel startup | ✅ Verified | 2026-12-12 |
| Eight-core CPU and cluster detection | ✅ Verified | 2026-12-19 |
| UFS storage and APFS mounting | ✅ Verified | 2026-12-15 |
| User data persistence across reboots | ✅ Verified | 2026-12-21 |
| Live USB serial logging | ✅ Verified | 2026-12-20 |
| Display resolution and scaling | ✅ Verified | 2026-12-21 |
| Lock screen | ✅ Verified | 2026-12-21 |
| Touch input | ✅ Verified | 2026-12-21 |
| Virtual Home via both volume buttons | ✅ Verified | 2026-12-21 |
| Swipe up to open Control Center | ✅ Verified | 2026-12-22 |
| Flashlight and brightness control | ✅ Verified | 2026-12-22 |
| Home screen (CPU rendering) | ✅ Verified | 2026-12-23 |
| Battery level and charging status | ✅ Verified | 2026-12-23 |
| Charging after USB reconnection | ✅ Verified | 2026-12-23 |
| Ringtone vibration and three virtual Home button haptic levels | ✅ Verified | 2026-12-24 |
| AssistiveTouch Home button | ✅ Verified | 2026-12-21 |
| Power button lock and wake | ✅ Verified | 2026-12-25 |
| Volume buttons and on-screen volume indicator | ✅ Verified | 2026-12-25 |
| USB serial recovery after rapid reconnections | ✅ Verified | 2026-12-23 |
| Three boot logging modes | ✅ Verified | 2026-12-25 |
| Device model and serial number management | ✅ Verified | 2026-12-25 |
| Apple USB communication, pairing and reconnection | ✅ Verified | 2026-12-26 |
| Display brightness control | ⏳ Planned |  |
| Automatic brightness | ⏳ Planned |  |
| Ambient light sensor | ⏳ Planned |  |
| Proximity sensor | ⏳ Planned |  |
| Accelerometer | ⏳ Planned |  |
| Gyroscope | ⏳ Planned |  |
| Compass | ⏳ Planned |  |
| Automatic screen rotation | ⏳ Planned |  |
| GPS positioning | ⏳ Planned |  |
| NFC | ⏳ Planned |  |
| Fingerprint recognition | ⏳ Planned |  |
| Physical Home button | ⏳ Planned |  |
| Three-position alert slider | ⏳ Planned |  |
| Wi-Fi | ⏳ Planned |  |
| Bluetooth connectivity | ⏳ Planned |  |
| Bluetooth audio | ⏳ Planned |  |
| Bluetooth Low Energy (BLE) | ⏳ Planned |  |
| Speaker playback and audible volume changes | ⏳ Planned |  |
| Earpiece playback | ⏳ Planned |  |
| Microphone recording | ⏳ Planned |  |
| 3.5 mm headphone jack | ⏳ Planned |  |
| Front camera | ⏳ Planned |  |
| Main rear camera | ⏳ Planned |  |
| Secondary rear camera | ⏳ Planned |  |
| Video recording | ⏳ Planned |  |
| USB OTG | ⏳ Planned |  |
| Dash Charge | ⏳ Planned |  |
| Dynamic CPU frequency scaling | ⏳ Planned |  |
| Temperature monitoring and thermal protection | ⏳ Planned |  |
| Deep sleep and power management | ⏳ Planned |  |
| Adreno 540 GPU driver | ⏳ Planned |  |
| Metal graphics API | ⏳ Planned |  |
| Hardware-accelerated system UI | ⏳ Planned |  |
| SIM card detection | ⏳ Planned |  |
| Cellular data | ⏳ Planned |  |
| Cellular voice calls | ⏳ Planned |  |
| SMS | ⏳ Planned |  |
| VoLTE | ⏳ Planned |  |

## OnePlus 5 model and serial numbers

Create one private file per phone from the repository root with Python 3.11 or newer. On Windows, use `python` if needed.

```sh
python3 scripts/device_identity.py create cheeseburger-01
python3 scripts/device_identity.py check cheeseburger-01
```

- Git ignores `device-identity/cheeseburger-01.toml` and its parent directory. Back up the file separately, securely copy the same file between Windows and Mac, and restore it if lost. Use a different alias for each phone.
- `device_serial` combines `CB5` with 7 random Base32 characters for a total of 10 characters. Creation refuses to overwrite an existing file. The tool prints only the last four characters.
- `model_number` defaults to the project code `MCB05` and accepts 1–16 uppercase letters or digits. The default region suffix `CH/A` gives `MCB05CH/A`. Override the fields with `--model-number` and `--region-info`. To change these fields later, edit `model_number` and `region_info` while preserving the serial. These are project identifiers with no Apple-issued retail identity.

Append `--device-identity cheeseburger-01` to your existing `./unixnu build payload` command, keeping your device, platform seed and Data arguments. Run `./unixnu bootimg` as usual. Use the same alias for all three logging modes. The build checks the ADT root properties `serial-number`, `model-number` and optional `region-info`. For a manual check, substitute your actual output path below.

```sh
python3 scripts/device_identity.py check cheeseburger-01 --adt /path/to/payload/stage/EFI/UniXNU/Payloads/kernel.macho.adt
```

The build preserves `iPhone10,2`, `D21AP` and the USB configuration. Verify About and paired system values separately on hardware. **Private images contain the full serial.** For public builds, omit the option and rebuild both the payload and boot image. Repacking an old payload retains its identifiers.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

### Key references and acknowledgments

We thank the maintainers and contributors of the following projects.

| Project | How it informed this port |
| --- | --- |
| [UniXNU/UniXNU](https://github.com/UniXNU/UniXNU) | Upstream build tools, device porting framework and component layout |
| [apple-oss-distributions/xnu](https://github.com/apple-oss-distributions/xnu) | IOKit services, user clients and power management interfaces |
| [MC-XiaoXiao/ios_sagit](https://github.com/MC-XiaoXiao/ios_sagit) | Mi 6 [UEFI exit checks](https://github.com/MC-XiaoXiao/ios_sagit/blob/f27abb29c3da42dd4a749b94c2b79b24ab338aa6/boot/bridge/firmware/firmware_rpm_cold.h) and [cold RPM initialization and channel adoption](https://github.com/MC-XiaoXiao/ios_sagit/blob/f27abb29c3da42dd4a749b94c2b79b24ab338aa6/drivers/power/QcomRPM/RPMTransport.h). The GlinkDxe hashes match, but the handoff conditions still need verification on the OnePlus 5. |
| [DinnerABC/UniXNU-cheeseburger](https://github.com/DinnerABC/UniXNU-cheeseburger) | OnePlus 5 iOS 16.7.16 port, power rail diagnostics and collected Mi 6 RPM references, for comparison only |
| [OnePlusOSS/android_kernel_oneplus_msm8998](https://github.com/OnePlusOSS/android_kernel_oneplus_msm8998) | OnePlus device trees, vibration motor and flash LED drivers |
| [LineageOS/android_kernel_oneplus_msm8998](https://github.com/LineageOS/android_kernel_oneplus_msm8998) | GPIO banks, I²C pin multiplexing, BQ27411 fuel gauge, SMB2 charger status, camera pipeline, modem startup and RPM GLINK queue initialization |
| [LineageOS/android_device_oneplus_cheeseburger](https://github.com/LineageOS/android_device_oneplus_cheeseburger) | OnePlus 5 firmware and camera module file lists |
| [LineageOS/android_device_oneplus_msm8998-common](https://github.com/LineageOS/android_device_oneplus_msm8998-common) | Shared Bluetooth and modem firmware configuration for the OnePlus 5 series |
| [torvalds/linux](https://github.com/torvalds/linux) | MSM8998 clocks, QUP I²C, SPMI, Q6V5, SMEM, UARTDM and the GLINK RPM transport protocol |
| [U-Boot](https://lore-kernel.gnuweeb.org/u-boot/20261214-qcom-rpm-glink-v3-0-30ae1820a81f@oss.qualcomm.com/) | Qualcomm’s proposed RPM GLINK v3 patches for APSS cleanup and FIFO cursor checks. The series was untested on MSM8998. |
| [GFander/UniXNU-kebab](https://github.com/GFander/UniXNU-kebab) | CPU copies and scaling of IOSurfaces, completion notifications and wide-gamut frame conversion on iOS 16 |
| [Nik300/viva-gpu](https://github.com/Nik300/viva-gpu) | IOSurfaceAccelerator request layout and callers on iOS 16.7.16 |
| [UniXNU/NativeMetal](https://github.com/UniXNU/NativeMetal) | AIR-to-NIR translation and Adreno 740 command encoding for comparison with the A540 |
| [UniXNU/LLM-Docs](https://github.com/UniXNU/LLM-Docs) | Native Metal diagnostics, GPU submission failure analysis and resource lifetime tracking |
| [chaotic-cx/mesa-mirror](https://github.com/chaotic-cx/mesa-mirror) | Mesa Freedreno A5xx rendering state and the IR3 shader compiler backend |
| [oosexgang/hakios-xnu-kernel](https://github.com/oosexgang/hakios-xnu-kernel) | XNU battery reporting, haptics, the CoreAnimation Metal plug-in and GPU buffer synchronization |
| [UniXNU/UniXNU-sheng](https://github.com/UniXNU/UniXNU-sheng) | Battery property updates and the work loop in ShengBattery |
| [aTechGeekDev/ios-apollo](https://github.com/aTechGeekDev/ios-apollo) | iOS 16 haptic device tree properties and VirtualAudio routing |
| [enesuzun2002/hakios-apollo](https://github.com/enesuzun2002/hakios-apollo) | The [haptics plug-in](scripts/cheeseburger-haptics-hal.c) follows its AudioServerPlugIn interface layout. See the [MIT notice](scripts/LICENSE.hakios-apollo). |
| [libimobiledevice/usbmuxd](https://github.com/libimobiledevice/usbmuxd) | Host-side USB multiplexing, device discovery and connection forwarding |
| [libimobiledevice/libimobiledevice](https://github.com/libimobiledevice/libimobiledevice) | Apple USB pairing and device information checks through lockdownd |
| [JamiKettunen/firmware-mainline-oneplus5](https://github.com/JamiKettunen/firmware-mainline-oneplus5) | Extracting BTFM.bin from OxygenOS and identifying OnePlus 5 Bluetooth firmware |
| [UniXNU/QcaBluetooth](https://github.com/UniXNU/QcaBluetooth) | Qualcomm Bluetooth controller initialization and HCI transport interfaces |
| [UniXNU/Ath12kWifi](https://github.com/UniXNU/Ath12kWifi) | Wi-Fi event delivery, buffer ownership and network interface integration, for architectural comparison only |
| [NWylynko/ios-flame](https://github.com/NWylynko/ios-flame) | Pixel 4 WCN3990 bring-up on iOS 16, GLINK queues and the wland bridge to en0 |
| [nithinyadavamaraboina-online/IOS-26-Hot](https://github.com/nithinyadavamaraboina-online/IOS-26-Hot) | WCN3990 service discovery over QRTR and the WLFW protocol |
| [gta4lunix/UniXNU-gta4l](https://github.com/gta4lunix/UniXNU-gta4l) | [Design notes](https://github.com/gta4lunix/UniXNU-gta4l/blob/main/docs/ios-26-hot-wifi-reference.md) on WCN3990 porting and platform differences |
| [filipnavara/UniXNU-asteroids](https://github.com/filipnavara/UniXNU-asteroids) | WCN6750 integration with wifid, Settings and device tree MAC addresses |

We maintain `devices/cheeseburger` independently and have not copied device code from the DinnerABC branch. We verify iOS 16.6.1 (20G81) features on the OnePlus 5 using this port.

## License

BSD-2-Clause-Patent. See [LICENSE](LICENSE).
