# R2.118 单次 RAM-only 待测清单（尚未执行）

- 范围：仅当用户另行给出一次明确的单次上机指令后执行；本轮只完成离线实现、构建和审包。禁止刷写、擦除、改 Data/OTG、真实 RPM/SCM/SSR 写入或开启 R3/production。
- 镜像：`img/ab-runs/r2118-handoff-evidence-20270102/cheeseburger-r2118-handoff-evidence.img`
  - 大小：`81,393,664 B`；SHA-256：`acbd60425473d1085052c39d1828e7143b90b366fc25e2311688ee75d4d67402`
  - FD：`44b78710d471ffbd1741842313b68ece27ebec6340177774db4359ee905ab9bc`；DxeCore：`bf80f12cd2a753b2dcb6613fef64ed6264ffeb8e98971e00a9fccfdb6965d93e`；DarwinBoot：`c62917dea9d16fba4ae2428cf67e01e0e470df2bdb0103099deb455fef4c9a39`
  - payload：`02d5c90af0172da73242045632100811ffd62eae209a112a65bd47439f1fb66a`；payload kernel：`f5f36765ed79198e6d8d6c066ae7c2b752565487a92c75e13e4126db3c8e09ce`；ADT：`f630ae18d9c97bad4e358be834a0643af13f935575c1a00186924eed0a0c4e8e`
  - 预期有效参数 `992 + NUL = 993/1024`：仅新增 `cb-rebs=1`，另保留 `cufsroot=1 offline-scaler-cpu=1`；不含 `cb-usbdiag=1`、`cb-rpm-bundle=1`、`cb-dbgcal=1` 或其他实验参数。
  - ADT `/chosen/unixnu,rpm-handoff-evidence-v1` 为 256 B 全零占位；`unixnu-log` 为 `debug=1 sinks=2 serial=1`。仓内默认 board 仍为 `debug=false serial=false`，且不含 `cb-rebs=1`。
- 审包：`r2118-package-audit.json` `46/46`，SHA-256 `fa26878fecb55e3126395c181578434d91e62d7595abb6baaff51997540ea391`；`verify.json` 各项为真，SHA-256 `b41e27342f76cfc4506a9fdb9499b89d46555141032c54f32d99cab800afc87a`。审包结论只覆盖镜像/打包静态事实。
- 回退：保留 R2.112 已验证候选 `img/ab-runs/r2110-return-w0-20270102/cheeseburger-r2110-return-w0.img`，SHA-256 `74ede11523eded9af16b022996e04755b9586260f3e8a068b1ec8e8b27b01feb`。A 异常不得自动重试；设备恢复后停手并保留证据。
- 身份与前置：确认唯一 OnePlus 5 `16149951`、无人抢占、可恢复、R2.118 镜像和审包含法且时间足够。设备当前若在 Android，可先核对 `adb -s 16149951` 身份；需要临时启动时再确认 fastboot 同一序列号。
- 采集（先确认 COM 端口与 USB 身份；窗口按启动余量留足）：
  `python scripts\unixnu\log.py com COM11 --seconds 450 --output com.txt --raw-output com.raw --identity 1209:0001 --serial 140493B4-A55B-593F-A96A-77EFFEDD7BA4 --reconnect --frame-timeout 5 --finish-frame-ms 2000 --stop-on-first-drop`
- 仅一次临时启动：`fastboot -s 16149951 boot <本地校验过的 cheeseburger-r2118-handoff-evidence.img>`。不得改为 `flash`，不得操作 Data/OTG。
- 主机判读（保存原始 `com.raw`、`com.txt.jsonl`、events 和文本）：
  `python scripts\cheeseburger_rpm_r2118_handoff_evidence.py --console com.txt --output cb-hev.json`
  - 严格模式要求 `CB-HEV hdr` 与 `CB-HEV end admission=0 r3=0` 均存在，且 header 的 nonce/attempt/len/CRC/flags/source/unknown 等字段与 256 B record 完全一致；`complete=true` 与 `protocol_instance_evidence_ready=true` 才可接受该次 CB-HEV 记录。
  - 记录内必须有非零 `boot_nonce`、`attempt` 1..3 且 `attempts_used` 一致、`fail=0`、`stage=2`、`handles>=1`、`unique=1`、`glink_image_size=0xc000`、预期的 image pin digest、非零 instance/interface digests、`flags` 到位、`source_mask=0x1f`、`unknown_mask=0x7f`，并含 4 个 64 B chunk（CRC32 通过）。缺 header/end、缺 chunk、冲突、截断、错 nonce/attempt、CRC/身份失败、未知/矛盾来源均为 UNKNOWN，不能补零通过。
  - 本记录仍固定报告 `producer_stopped/local_fence/unique_successor_writer/rx_initial_prefix/next_message_id/full_toc_digest/local_queue/hardware_handoff_ready/R3` 为 unknown/false。它不能单独证明 AP FIFO 排空或独占。
- 健康：同启动至少观察 300 秒，检查 launchd、SpringBoard、桌面/触摸与无 panic/900E；COM 断链与设备复位分开记录。必要时按已审计流程回 Android 并保留现场。
- 立即停止：`--stop-on-first-drop` 触发或 `dropped_bytes` 非零；raw/CRC/序号/尾帧异常；CB-HEV header/end/chunks 缺失、冲突、错 boot nonce/attempt、字段不一致；`valid=0`、`fail!=0`；panic/900E/非预期复位；设备身份不对或采集不可用。停止后不重试、不裁剪原始数据、不开启任何真实 RPM/SCM/SSR 或 R3/production。
