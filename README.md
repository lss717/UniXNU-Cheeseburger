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

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

`devices/cheeseburger` is a clean in-tree implementation. The `ios-16.7.16` branch of `DinnerABC/UniXNU-cheeseburger` is reference material only; its device code is not copied or treated as evidence for the iOS 16.6.1 target.

## License

BSD-2-Clause-Patent. See [LICENSE](LICENSE).
