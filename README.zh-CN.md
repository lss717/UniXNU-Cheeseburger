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

## 适配进度

| 功能 | 进度 | 完成时间 |
| --- | --- | --- |
| UEFI 引导与 XNU 内核启动 | ✅ 已验收 | 2026-12-12 |
| CPU 八核与大小核识别 | ✅ 已验收 | 2026-12-19 |
| UFS 存储与 APFS 挂载 | ✅ 已验收 | 2026-12-15 |
| 用户数据跨重启保留 | ✅ 已验收 | 2026-12-21 |
| USB COM 实时日志 | ✅ 已验收 | 2026-12-20 |
| 屏幕分辨率与画面缩放 | ✅ 已验收 | 2026-12-21 |
| 锁屏显示 | ✅ 已验收 | 2026-12-21 |
| 触摸输入 | ✅ 已验收 | 2026-12-21 |
| 音量双键模拟 Home | ✅ 已验收 | 2026-12-21 |
| 上滑打开控制中心 | ✅ 已验收 | 2026-12-22 |
| 手电筒开关与亮度调节 | ✅ 已验收 | 2026-12-22 |
| 桌面显示（CPU 渲染） | ✅ 已验收 | 2026-12-23 |
| 电量显示与充电状态 | ✅ 已验收 | 2026-12-23 |
| USB 拔插恢复充电 | ✅ 已验收 | 2026-12-23 |
| 铃声振动与虚拟 Home 键三档触感 | ✅ 已验收 | 2026-12-24 |
| 辅助触控 Home 按钮 | ✅ 已验收 | 2026-12-21 |
| 电源键锁屏与唤醒 | ✅ 已验收 | 2026-12-25 |
| 音量上下键与系统音量条显示 | ✅ 已验收 | 2026-12-25 |
| USB COM 快速连续拔插重连 | ✅ 已验收 | 2026-12-23 |
| 三种启动日志模式 | ✅ 已验收 | 2026-12-25 |
| 手机型号与设备序列号管理 | ✅ 已验收 | 2026-12-25 |
| Apple USB 通信、配对与重连 | ✅ 已验收 | 2026-12-26 |
| 屏幕亮度调节 | ⏳ 待适配 |  |
| 自动亮度调节 | ⏳ 待适配 |  |
| 环境光传感器 | ⏳ 待适配 |  |
| 距离传感器 | ⏳ 待适配 |  |
| 加速度传感器 | ⏳ 待适配 |  |
| 陀螺仪 | ⏳ 待适配 |  |
| 电子罗盘 | ⏳ 待适配 |  |
| 屏幕自动旋转 | ⏳ 待适配 |  |
| GPS 定位 | ⏳ 待适配 |  |
| NFC | ⏳ 待适配 |  |
| 指纹识别 | ⏳ 待适配 |  |
| 实体 Home 按钮 | ⏳ 待适配 |  |
| 三段式静音开关 | ⏳ 待适配 |  |
| Wi-Fi | ⏳ 待适配 |  |
| 蓝牙连接 | ⏳ 待适配 |  |
| 蓝牙音频 | ⏳ 待适配 |  |
| 低功耗蓝牙（BLE） | ⏳ 待适配 |  |
| 扬声器播放与实际音量变化 | ⏳ 待适配 |  |
| 听筒播放 | ⏳ 待适配 |  |
| 麦克风录音 | ⏳ 待适配 |  |
| 3.5 mm 耳机接口 | ⏳ 待适配 |  |
| 前置摄像头 | ⏳ 待适配 |  |
| 后置主摄 | ⏳ 待适配 |  |
| 后置副摄 | ⏳ 待适配 |  |
| 视频录制 | ⏳ 待适配 |  |
| USB OTG | ⏳ 待适配 |  |
| DASH 快速充电 | ⏳ 待适配 |  |
| CPU 动态调频 | ⏳ 待适配 |  |
| 温度监控与过热保护 | ⏳ 待适配 |  |
| 深度休眠与低功耗管理 | ⏳ 待适配 |  |
| Adreno 540 GPU 驱动 | ⏳ 待适配 |  |
| Metal 图形接口 | ⏳ 待适配 |  |
| 系统界面硬件加速 | ⏳ 待适配 |  |
| SIM 卡识别 | ⏳ 待适配 |  |
| 蜂窝移动数据 | ⏳ 待适配 |  |
| 蜂窝通话 | ⏳ 待适配 |  |
| 短信 | ⏳ 待适配 |  |
| VoLTE | ⏳ 待适配 |  |

## 一加 5 的型号号码与序列号

每台手机只生成一次私有配置。在仓库根目录使用 Python 3.11 或更新版本，Windows 可将 `python3` 换成 `python`。

```sh
python3 scripts/device_identity.py create cheeseburger-01
python3 scripts/device_identity.py check cheeseburger-01
```

- 配置保存在 `device-identity/cheeseburger-01.toml`，整个目录已由 Git 忽略。请单独备份，在 Windows 与 Mac 间安全复制同一份文件。文件丢失时恢复备份。换手机时使用新别名。
- `device_serial` 由 `CB5` 和 7 位随机 Base32 字符组成，共 10 位。重复创建会失败。工具只显示末四位。
- `model_number` 默认使用项目编号 `MCB05`，允许 1–16 位大写英文字母或数字。地区后缀默认为 `CH/A`，组合为 `MCB05CH/A`。可用 `--model-number` 和 `--region-info` 分别指定。已有配置可单独编辑 `model_number` 和 `region_info`，保留原序列号。两者均为项目配置，不代表 Apple 分配的销售身份。

在原有 `./unixnu build payload` 命令中追加 `--device-identity cheeseburger-01`，保留原有设备、平台种子和 Data 参数，然后照常运行 `./unixnu bootimg`。三种日志模式均使用同一别名。构建时校验 ADT 根节点的 `serial-number`、`model-number` 和可选的 `region-info`。手动复核时，将下方路径替换为实际输出路径。

```sh
python3 scripts/device_identity.py check cheeseburger-01 --adt /path/to/payload/stage/EFI/UniXNU/Payloads/kernel.macho.adt
```

保持 `iPhone10,2`、`D21AP` 和原 USB 配置不变。镜像回读只验证写入，关于本机与配对后系统返回值需另行实测。**私人镜像含完整编号**。发布通用镜像前去掉该参数，重新构建 payload 和 bootimg，不能仅重新打包旧 payload。

## 参与贡献

见 [CONTRIBUTING.md](CONTRIBUTING.md)。

### 主要参考项目与致谢

感谢以下项目的维护者和贡献者。

| 项目 | 参考内容 |
| --- | --- |
| [UniXNU/UniXNU](https://github.com/UniXNU/UniXNU) | 上游构建工具、设备移植框架和组件组织 |
| [apple-oss-distributions/xnu](https://github.com/apple-oss-distributions/xnu) | IOKit 服务、用户客户端和电源管理接口 |
| [MC-XiaoXiao/ios_sagit](https://github.com/MC-XiaoXiao/ios_sagit) | 小米 6 的 [UEFI 退出检查](https://github.com/MC-XiaoXiao/ios_sagit/blob/f27abb29c3da42dd4a749b94c2b79b24ab338aa6/boot/bridge/firmware/firmware_rpm_cold.h)、[RPM 冷启动与已有通道接管](https://github.com/MC-XiaoXiao/ios_sagit/blob/f27abb29c3da42dd4a749b94c2b79b24ab338aa6/drivers/power/QcomRPM/RPMTransport.h)。两端构建校验的 GlinkDxe 哈希相同，交接条件仍需在一加 5 上验证 |
| [DinnerABC/UniXNU-cheeseburger](https://github.com/DinnerABC/UniXNU-cheeseburger) | 一加 5 的 iOS 16.7.16 移植、供电排查及小米 6 RPM 参考资料，仅供对照 |
| [OnePlusOSS/android_kernel_oneplus_msm8998](https://github.com/OnePlusOSS/android_kernel_oneplus_msm8998) | 一加 5 原厂设备树、振动马达和闪光灯驱动 |
| [LineageOS/android_kernel_oneplus_msm8998](https://github.com/LineageOS/android_kernel_oneplus_msm8998) | GPIO 分区、I²C 引脚复用、BQ27411 电量计、SMB2 充电状态、相机数据通路、基带启动及 RPM GLINK 队列初始化 |
| [LineageOS/android_device_oneplus_cheeseburger](https://github.com/LineageOS/android_device_oneplus_cheeseburger) | 一加 5 专用固件和相机模组文件清单 |
| [LineageOS/android_device_oneplus_msm8998-common](https://github.com/LineageOS/android_device_oneplus_msm8998-common) | 一加 5 系列共用的蓝牙和基带固件配置 |
| [torvalds/linux](https://github.com/torvalds/linux) | MSM8998 时钟、QUP I²C、SPMI、Q6V5、SMEM、UARTDM 及 GLINK RPM 传输协议 |
| [U-Boot](https://lore-kernel.gnuweeb.org/u-boot/20261214-qcom-rpm-glink-v3-0-30ae1820a81f@oss.qualcomm.com/) | Qualcomm 的 RPM GLINK v3 补丁提案，参考 APSS 清理和 FIFO 游标检查。该系列未在 MSM8998 上测试 |
| [GFander/UniXNU-kebab](https://github.com/GFander/UniXNU-kebab) | iOS 16 的 IOSurface CPU 拷贝、缩放、完成通知及宽色域帧转换 |
| [Nik300/viva-gpu](https://github.com/Nik300/viva-gpu) | 对照 iOS 16.7.16 的 IOSurfaceAccelerator 请求布局和调用方 |
| [UniXNU/NativeMetal](https://github.com/UniXNU/NativeMetal) | AIR 到 NIR 的转换和 Adreno 740 命令编码，用于对比 A540 的实现差异 |
| [UniXNU/LLM-Docs](https://github.com/UniXNU/LLM-Docs) | 原生 Metal 调试、GPU 提交失败分析与资源生命周期记录 |
| [chaotic-cx/mesa-mirror](https://github.com/chaotic-cx/mesa-mirror) | Mesa Freedreno 的 A5xx 渲染状态及 IR3 着色器编译后端 |
| [oosexgang/hakios-xnu-kernel](https://github.com/oosexgang/hakios-xnu-kernel) | XNU 电池状态发布、触感输出、CoreAnimation 的 Metal 插件及 GPU 缓冲区同步 |
| [UniXNU/UniXNU-sheng](https://github.com/UniXNU/UniXNU-sheng) | ShengBattery 的电池属性批量发布与工作循环 |
| [aTechGeekDev/ios-apollo](https://github.com/aTechGeekDev/ios-apollo) | iOS 16 触感设备树配置和 VirtualAudio 路由 |
| [enesuzun2002/hakios-apollo](https://github.com/enesuzun2002/hakios-apollo) | [触感插件](scripts/cheeseburger-haptics-hal.c) 沿用其 AudioServerPlugIn 接口布局，保留 [MIT 许可声明](scripts/LICENSE.hakios-apollo) |
| [libimobiledevice/usbmuxd](https://github.com/libimobiledevice/usbmuxd) | 主机端 USB 多路复用、设备发现与连接转发 |
| [libimobiledevice/libimobiledevice](https://github.com/libimobiledevice/libimobiledevice) | 通过 lockdownd 验证 Apple USB 配对与设备信息读取 |
| [JamiKettunen/firmware-mainline-oneplus5](https://github.com/JamiKettunen/firmware-mainline-oneplus5) | 从 OxygenOS 提取一加 5 的 BTFM.bin 并识别蓝牙固件 |
| [UniXNU/QcaBluetooth](https://github.com/UniXNU/QcaBluetooth) | 高通蓝牙控制器初始化及 HCI 传输接口 |
| [UniXNU/Ath12kWifi](https://github.com/UniXNU/Ath12kWifi) | Wi-Fi 事件分发、缓冲区管理与系统网络接口接入，仅供架构对照 |
| [NWylynko/ios-flame](https://github.com/NWylynko/ios-flame) | Pixel 4 在 iOS 16 上的 WCN3990 初始化、GLINK 队列及 wland 与 en0 的桥接 |
| [nithinyadavamaraboina-online/IOS-26-Hot](https://github.com/nithinyadavamaraboina-online/IOS-26-Hot) | WCN3990 的 QRTR 服务发现和 WLFW 协议 |
| [gta4lunix/UniXNU-gta4l](https://github.com/gta4lunix/UniXNU-gta4l) | WCN3990 [移植方案与平台差异分析](https://github.com/gta4lunix/UniXNU-gta4l/blob/main/docs/ios-26-hot-wifi-reference.md) |
| [filipnavara/UniXNU-asteroids](https://github.com/filipnavara/UniXNU-asteroids) | WCN6750 接入 wifid、系统设置及设备树 MAC 地址的经验 |

本仓库独立维护 `devices/cheeseburger`，未复制 DinnerABC 分支的设备代码。iOS 16.6.1（20G81）的功能验证以本项目在一加 5 上的实测结果为准。

## 许可证

BSD-2-Clause-Patent，见 [LICENSE](LICENSE)。
