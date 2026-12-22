<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg">
    <img alt="UniXNU" src="assets/logo-light.svg" width="200">
  </picture>
</p>

<p align="center">
  <a href="https://unixnu.com"><img alt="文档" src="https://img.shields.io/badge/docs-unixnu.com-2A5BD7?logo=readthedocs&logoColor=white"></a>
  <a href="https://t.me/unixnu"><img alt="Telegram" src="https://img.shields.io/badge/Telegram-@unixnu-26A5E4?logo=telegram&logoColor=white"></a>
  <a href="https://qun.qq.com/universal-share/share?ac=1&authKey=Pubz23DOCY76nxjlGuSms2zesk4jRvas4zrXJRYk7omf7CprXbGQigLEI%2BCoYR8D&busi_data=eyJncm91cENvZGUiOiIxMTI2MTE2NzU5IiwidG9rZW4iOiJwSHJsUDN1UnN2Vi8yM210TjJRbzBIcERmcUpyOS9lb0hHVVpadWdvVFdScVpSYUFLT1YzTk5TWC9mN2xWYmtIIiwidWluIjoiMzE1MTEwOTc0MSJ9&data=_cJgr-jX9yJ2-GXwVjRN5FOhDyk5B-HAfIk5LSunbW_XkkmKqNXbpH33wzP93J0p9DI1fbjgBUrUfTVhwDcxjg&svctype=4&tempid=h5_group_info"><img alt="QQ 群" src="https://img.shields.io/badge/QQ%20Group-join-12B7F5?logo=qq&logoColor=white"></a>
  <a href="https://x.com/UniXNU_new"><img alt="X" src="https://img.shields.io/badge/X-@UniXNU__new-000000?logo=x&logoColor=white"></a>
</p>

**本项目始终免费、自由、开源，且不分发 Apple 和任何厂商的私有二进制以合规。请不要通过盈利性质的网盘分发或销售预编译镜像。若您执意如此，请[参见](https://baidu.ma/?q=5a2k5YS/5oCO5LmI5Yqe55CG5oi35Y+j5pys)。**

<p align="center">
  <a href="README.md">English</a> | 简体中文
</p>

# UniXNU

> **迁移通知：** 请按[迁移指南](https://unixnu.com/zh/porting/migration)更新设备仓库，接入共享 SoC 支持并统一组件名称。

一个独立项目，通过 UEFI 在非 Apple ARM64 硬件上运行 iOS 与 macOS。UniXNU 类似 OpenCore，是通用的 UEFI 环境和驱动加载系统：通过统一的 UEFI 层加载设备所需的驱动并启动系统。当前默认目标是一加 5（cheeseburger，MSM8998），使用 iPhone 8 Plus 的 iOS 16.6.1（20G81）用户态。

UniXNU 为不同 SoC 和设备的移植提供共享构建工具、ARM64 支持、OS 配置和可复用组件。SoC 仓库提供公共平台支持，设备仓库提供板级配置和硬件集成。

**当前目标：** 一加 5 / cheeseburger / MSM8998，使用 iPhone 8 Plus iOS 16.6.1（20G81）用户态和 A540 GPU 移植路径。

文档：[unixnu.com](https://unixnu.com/zh/)。从[移植设备](https://unixnu.com/zh/porting/)或[构建与启动](https://unixnu.com/zh/building)开始。

## 仓库

| 仓库 | 内容 |
| --- | --- |
| [UniXNU-Cheeseburger](https://github.com/lss717/UniXNU-Cheeseburger) | 构建工具、组件目录与源码、ARM64 支持、OS 配置、UEFI package、文档 |
| `devices/cheeseburger/` | 由本仓库维护的一加 5 板级配置、DTS、打包和设备运行时 |
| [UniXNU-msm8998-common](https://github.com/lss717/UniXNU-msm8998-common) | 外部 MSM8998 SoC 支持，固定到 `8227828eb1706b51aea9762bd46006328d91db26` |
| [edk2-msm8998](https://github.com/lss717/edk2-msm8998) | 一加 5 的外部 MSM8998 UEFI 后端，固定到 `unixnu-cheeseburger` 分支的 `f3ca800eaf67a0450ee3445560da463cc0eab05c` |

主仓库直接管理组件源码和一加 5 设备树。MSM8998 UEFI 集成仍是独立输入。默认 CI 目标是 `devices/cheeseburger`，使用 `cheeseburger_defconfig` 和 OS profile `ios-16.6.1-20G81`。根镜像写入专用 `userdata_ios` 分区，不改动 Android 原有的 `userdata` 分区。

## 参与贡献

见 [CONTRIBUTING.md](CONTRIBUTING.md)。

`devices/cheeseburger` 是本仓库自行维护的干净实现。`DinnerABC/UniXNU-cheeseburger` 的 `ios-16.7.16` 分支仅作为参考资料，不复制其中的设备代码，也不把旧分支结果当作 iOS 16.6.1 目标的实机证据。

## 许可证

BSD-2-Clause-Patent，见 [LICENSE](LICENSE)。
