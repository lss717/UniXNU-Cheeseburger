# A540 GPU M1 — ClockDxe FD/PE 离线审计（20G81）

日期：2027-01-02
状态：**M1 离线实现完成；未打包、未上机、未调用任何固件函数、未访问 RPM/MMIO/供电/时钟。**
对应提交范围：GPU 独立分支 `gpu/cheeseburger-a540-metal-20g81`。

## 范围与结论

M1 只分析已生成的 UEFI FD/PE 与构建预算。它不加载 PE、不执行固件、不调用
`LocateProtocol`，也不把静态安装路径当作运行期已调度或协议已存在的证明。

本轮可复现结论：

1. `ClockDxe` 通过 FFS 目录 GUID `4DB5DEA6-5302-4D1A-8A82-677A683B0D29`
   定位，不靠原始 GUID 字符串命中。
2. 本机 PE 的 Clock 协议接口位于 `0x16110`，`Version` 静态初值为 **`0x10005`**，
   随后是 **18 个** DIR64 函数指针；协议表共 `8 + 18 * 8 = 152` 字节，结束于
   `0x161a8` 之前。`0x161a8` 不是接口槽位，也不是 DIR64 目标。
3. `0x10005` 与 DinnerABC 参考头文件的 `0x10009` **不兼容**。`0x10009` 声明
   31 个方法，按参考顺序第一个分叉在偏移 `0x88`：本机是 `GetCpuFreqHz`，参考是
   `GetMaxPerfLevel`。因此不能把 DinnerABC 的槽位顺序套到本机。
4. 本机 EFI wrapper 通过全局 DAL handle（`0x1d780`）调用内部 `DalClock`
   vtable（`0x107f0`），再经桥接 RVA 到实际引擎。18 个协议槽已逐一绑定。
5. 两条名称查询已被追踪到引擎：
   - `GetClockID`：`0x145c` → DAL vtable `+0x48`（`0x1b1c`）→ `0x2780`；
   - `GetClockPowerDomainID`：`0x1718` → DAL vtable `+0xa0`（`0x1bf8`）→ `0x3ab4`。
   这两条路径只调用 PE 内 `0x79e0` 的字节串比较辅助函数，读取运行期 context
   的时钟/域表，不调用 NPA、RPM、HWIO，也不含 MMIO 访问。
6. 发布路径存在于主入口 `0x18e0`：以 `DALDEVICEID_CLOCK=0x02000145` 调用 DAL
   attach helper `0x79c0`，成功分支把 `0x16060` 的 Clock GUID 和 `0x16110` 的接口
   经 Boot Services 的 `+0x148` 槽（`InstallMultipleProtocolInterfaces`）安装。
   **这只证明静态安装路径存在；同次启动是否已调度、安装是否成功及生命周期未证实。**

## 固定输入与外部对照

- 基线 on-FD：`img/ab-runs/r294-r295-usb-diag-20270102/artifacts/on-MSM8998PKG_UEFI.fd`
  - 6,291,456 字节，SHA-256
    `a7babda73e62509c4a5f22b5f364bdd9a7fe14951a741c2c14bf511ba37c9a3d`
  - 解压 inner FV 6,718,792 字节（base 8），81 个 FFS 文件；inner FV 长度 `0x668540`
  - ClockDxe FFS 相对 inner FV 偏移 1,572,072（`0x17fce8`），FFS 大小 131,162，类型
    `0x07`，state `0xf8`
  - PE MZ 在解压 blob 偏移 `0x17fd34`（相对 inner FV `0x17fd2c`）；PE 131,072 字节
  - PE SHA-256：
    `b4020fc78a80d9335bfaf74ad7831a096c4e2a2a978a0f2b2178e132f73a0ac6`
  - PE `ImageBase=0`、entry `0x1158`、`.text` `0x1000..0x16000`、`.data`
    `0x16000..0x1f000`、`.reloc` `0x1f000..0x20000`
  - `.reloc` 解析：21 个块，type 10 共 1,635 项，type 0 padding 329 项；
    `0x16118..0x161a0` 均有 DIR64；`0x16110` 和 `0x161a8` 均不在 DIR64 集合中。

- 合并后 Mac 独立工作树构建的 FD（M0 `d28f628c`，firmware 已重编）：
  - 6,291,456 字节，SHA-256
    `28c6f83c743197b5257196a23f206090ceb0feda54365276eed6688b50197588`
  - 新版 ClockDxe PE 仍为上面的
    `b4020fc78a80d9335bfaf74ad7831a096c4e2a2a978a0f2b2178e132f73a0ac6`。

- 公开的相同版本 ABI 参考（仅记录固定来源与摘要，不复制源码）：
  - repo `David112x/android-firmware-qti-sdm660`
  - commit `b5e5bb9ed6c92442fd502b3e726d7c8024dc0763`
  - path `boot_images/QcomPkg/Include/Protocol/EFIClock.h`
  - SHA-256
    `72d54545a53c9a039ff944ef77e0a0627157170d4038e8f806cf211c6cfc7fd9`
  - `EFI_CLOCK_PROTOCOL_VERSION=0x0000000000010005`，`Version` 后 18 个方法。

- DinnerABC `0x10009` 对照：
  - commit `f971fa1df92985d0244b84d34cde0af4328d24cf`
  - `EFIClock.h` SHA-256
    `4a215bb2111a0ffca8cca53651ee08178b2ea7333b16bd3325bec9a898cb8cee`
  - 31 个方法；若按该顺序套用，`0x16198` 会落成 `GetMinPerfLevel`，与本机
    `GetCpuFreqHz` 不同。该参考不能作为本机 ABI。

## 逐槽 ABI 与实现链路

所有 EFI wrapper 都**忽略调用者传入的 `This`**，改从 RVA `0x1d780` 的全局 DAL handle
取对象。wrapper 对 `NULL` 输出/名称指针返回 `0x8000000000000002`
（`EFI_INVALID_PARAMETER`）；普通方法将内部调用的非零结果映射为
`0x8000000000000018`（`EFI_PROTOCOL_ERROR`）。特殊例外是 `IsClockEnabled` 与
`IsClockOn`：输出非空时，wrapper 先把栈上 1 字节输出清 0，内部返回后复制该字节并
**无条件返回 `EFI_SUCCESS`，忽略内部调用状态**。这是本机二进制静态观察，不应被当成
“查询成功即状态为真”。

| 协议偏移 | 方法 | EFI wrapper RVA | Dal vtable index | 桥接 RVA → 引擎 RVA | wrapper 状态/输出语义 |
|---|---:|---:|---:|---|---|
| `0x08` | `GetClockID` | `0x145c` | 9 | `0x1b1c` → `0x2780` | 空 `ClockId`→INVALID；内部非零→PROTOCOL |
| `0x10` | `EnableClock` | `0x14ec` | 10 | `0x1b30` → `0x2ac8` | 内部非零→PROTOCOL |
| `0x18` | `DisableClock` | `0x1520` | 11 | `0x1b44` → `0x2c6c` | 内部非零→PROTOCOL |
| `0x20` | `IsClockEnabled` | `0x1554` | 16 | `0x1ba8` → `0x36cc` | 空输出→INVALID；非空忽略内部状态并返回 SUCCESS |
| `0x28` | `IsClockOn` | `0x15b0` | 17 | `0x1bbc` → `0x3734` | 空输出→INVALID；非空忽略内部状态并返回 SUCCESS |
| `0x30` | `SetClockFreqHz` | `0x160c` | 12 | `0x1b58` → `0x2fdc` | 空 `ResultFreq`→INVALID；内部非零→PROTOCOL |
| `0x38` | `GetClockFreqHz` | `0x1654` | 18 | `0x1bd0` → `0x379c` | 空 `FreqHz`→INVALID；内部非零→PROTOCOL |
| `0x40` | `CalcClockFreqHz` | `0x169c` | 30 | `0x1c90` → `0x3a84` | 空 `FreqHz`→INVALID；内部非零→PROTOCOL |
| `0x48` | `SelectExternalSource` | `0x16e4` | 19 | `0x1be4` → `0x38a0` | 内部非零→PROTOCOL |
| `0x50` | `GetClockPowerDomainID` | `0x1718` | 20 | `0x1bf8` → `0x3ab4` | 空 `ClockPowerDomainId`→INVALID；内部非零→PROTOCOL |
| `0x58` | `EnableClockPowerDomain` | `0x1760` | 21 | `0x1c0c` → `0x3b50` | 内部非零→PROTOCOL |
| `0x60` | `DisableClockPowerDomain` | `0x1794` | 22 | `0x1c20` → `0x3bec` | 内部非零→PROTOCOL |
| `0x68` | `EnterLowPowerMode` | `0x17c8` | 28 | `0x1c68` → `0x7db4` | 内部非零→PROTOCOL |
| `0x70` | `ExitLowPowerMode` | `0x17fc` | 29 | `0x1c7c` → `0x7f18` | 内部非零→PROTOCOL |
| `0x78` | `SetClockDivider` | `0x1830` | 13 | `0x1b6c` → `0x3558` | 内部非零→PROTOCOL |
| `0x80` | `ResetClock` | `0x1864` | 15 | `0x1b94` → `0x35f0` | 内部非零→PROTOCOL |
| `0x88` | `GetCpuFreqHz` | `0x1898` | 33 | `0x1ccc` → `0x8088` | 空 `FreqHz`→INVALID；内部非零→PROTOCOL |
| `0x90` | `SetExternalSourceDiv` | `0x14a4` | 34 | `0x1ce0` → `0x280c` | 空名称→INVALID；内部非零→PROTOCOL |

`0x107f0` 的 35 个有文档 DalClock 前缀方法全部有 DIR64；其后还观察到 4 个
额外已重定位项 `0x2608/0x2634/0x2668/0x269c`，没有把它们归入公开 EFI 接口。

### 名称查询是否触发 NPA、时钟或 MMIO

- `GetClockID` 的 0x2780 函数（35 条指令）仅有一条直接调用 `0x79e0`，无 `BLR/BR`；
  `0x79e0` 是 PE 内逐字节比较 helper。函数只读 `[ctx+0x100]`（数量）和
  `[ctx+0x108]`（节点表，stride `0x20`），输出先是 0，命中后写入匹配节点指针。
  未发现 NPA、RPM、HWIO 或 MMIO 调用。
- `GetClockPowerDomainID` 的 0x3ab4 函数（38 条指令）同样仅调用 `0x79e0`，只读
  `[ctx+0x110]` 和 `[ctx+0x118]`（stride `0x28`），命中后写入匹配域节点指针。
- 因此，这两个名称查询的**返回值是本机运行期 driver context 表项的指针**，不是可由
  参考头文件推导的数值 ID；跨实例稳定性未证明。`ClockName` 为空时引擎返回内部
  `-0x18`，经过 EFI wrapper 后得到 `EFI_PROTOCOL_ERROR`（不是 INVALID）。
- 其余 16 个方法的 EFI wrapper 与 Dal 分发链已核对，但引擎的实际 NPA/时钟/MMIO
  副作用未在 M1 证明；其中 `IsClockEnabled`/`IsClockOn` 的 wrapper 还会吞掉内部错误。

## 发布路径与风险边界

- 主入口 `0x18e0` 先以 `x19=0x160f0` 进入 DAL attach 辅助路径，随后在 `0x1904/0x190c`
  组成 `w0=0x02000145`（`DALDEVICEID_CLOCK`）、`x1=0x1d780` 调 `0x79c0`；
  `0x1918` 只有在 `w0==0` 时进入安装分支。
- 安装分支把 `x2=0x16110`、`x1=0x16060`、`gBS=[0x1d7e8]` 加载后，调用
  `[gBS+0x148]`。该偏移与既有的 DxeCore Boot Services 证据对应
  `CoreInstallMultipleProtocolInterfaces`；这里仍只作静态路径核对。
- `ClockDxe` 及其依赖的加载/调度本身可能触发既有初始化路径。此前 R2.33 已指出
  `Clock_InitImage` 路径存在 NPA resource 初始化调用；因此即使名称查询引擎本身无
  NPA/MMIO，M2 也必须把驱动调度、初始化、`LocateProtocol` 的生命周期分开评估，
  不能把“查名字很干净”外推为整次启动无副作用。
- `0x161a8` 紧邻表尾，值为 `0x02000145` 且没有 DIR64；`0x161b0`/`0x161b8`
  等同址数据也未当作 EFI 0x10005 槽位。

## 预算核验（M0 合并后 Mac 独立工作树）

下列数值来自 `d28f628c` 的独立 GPU 工作树；只编译 firmware/kernel/package/payload，
**没有生成 boot image**。

- 合并后 FD：SHA-256 `28c6f83c743197b5257196a23f206090ceb0feda54365276eed6688b50197588`
- FVMAIN：总量 6,694,208（`0x662540`），已用 6,694,200（`0x662538`），**余 8 B**
  （`FVMAIN.Fv.txt` SHA-256
  `72a858d37cfe960c148bdc13a991b44fc84d91a800a7def4d2a0a8ad4428df8b`）。
  同一固件构建日志的 `FVMAIN_COMPACT` 为总量 6,258,688、已用 1,297,080、余
  4,961,608 字节（`0x4bb548`）。
- 默认 payload 的启动参数为 **982 字节 + NUL = 983/1024**，余 41 字节；包含
  `cufsroot=1`、`offline-scaler-cpu=1`、`sheng-data-persist=2`、`gpu-addon=1`，
  使用 8 CPU 与既有 addon。历史打包对照：r295 带 `cb-usbdiag=1` 为
  995+NUL=996/1024（余 28）；A2b.30 为 1008+NUL=1009/1024（余 15）。本轮没有
  新增任何 boot arg，也未为 M2 预留槽位。
- payload FAT 卷 `OP5ESP`：76 MiB（79,691,776 B）；FAT32、1,024 B cluster、
  77,204 declared clusters；树引用 58,637 个 cluster（文件内容 60,037,656 B，
  文件分配 60,040,192 B），剩余 **18,567 clusters = 19,012,608 B**。payload
  SHA-256 `0c82f7f386255279b55f9b1f59554960607a6aba6dc90f50a053606ea78bd391`。
  （FAT 元数据/目录占用的 cluster 与文件树引用分开计；它不是可写 ESP 中可随意覆盖
  的空间证明。）
- 交接记录 REBS：记录总长 4,608 B；header 256 B；事件区 32 × 128 B = 4,096 B
  （结束于 4,352）；CRC 4 B（偏移 4,604）；保留尾区 252 B 已被
  tracker diag 88 + order diag 144 + tail diag 20 **全部分配，剩余 0 B**。因此不能
  假设可再加一条同格式诊断；这也不是“第 9 个槽位”。

## 证据文件与复现

- 基线审计证据：`tools/a540/evidence/20g81-eficlock-fd-pe-audit.json`
- 合并后 FD + 预算证据：
  `tools/a540/evidence/20g81-eficlock-post-m0-build-audit.json`
- 审计器：`tools/a540/eficlock_fd_pe_audit.py`
- 负测与回放：`tests/a540/test_eficlock_fd_pe_audit.py`

复现基线（在 GPU 独立工作树）：

```powershell
python tools/a540/eficlock_fd_pe_audit.py `
  --fd E:\WindowsData\Project\ios16\img\ab-runs\r294-r295-usb-diag-20270102\artifacts\on-MSM8998PKG_UEFI.fd `
  --expect-fd-sha256 a7babda73e62509c4a5f22b5f364bdd9a7fe14951a741c2c14bf511ba37c9a3d `
  --expect-pe-sha256 b4020fc78a80d9335bfaf74ad7831a096c4e2a2a978a0f2b2178e132f73a0ac6 `
  --output tools\a540\evidence\20g81-eficlock-fd-pe-audit.json
```

合并后预算复现使用同一脚本的 `--fd`、`--fvmain-text`、`--payload-json`、
`--payload-image` 参数；输入来自 Mac 独立 GPU 工作树的 `FVMAIN.Fv.txt`、
`payload.json`、`payload.img` 和 `MSM8998PKG_UEFI.fd`，证据只保存哈希与数值，不保存
固件二进制。

```powershell
python -m unittest discover -s tests/a540 -p 'test_eficlock_fd_pe_audit.py' -v
```

负测覆盖：假 GUID 命中、截断 FD、FFS 长度/状态/扩展头、未知版本 `0x10009`、
越界协议槽、错误 `SizeOfImage`、缺失 DIR64、发布指令变异、缺失输出 guard、
`IsClockEnabled` 忽略内部状态的语义变异、名称查询意外调用、FVMAIN/参数/REBS 预算
算术。审计器对未列出的版本或不在原生 `.text` 的槽位 fail-closed。

## 未证实项与 M1 停手边界

1. 未证明本次启动是否实际加载 `ClockDxe`、协议是否成功安装或运行期是否可被
   `LocateProtocol` 找到。静态发布路径不等于运行期结果；后续 M2 必须在独立授权下
   做只读 `LocateProtocol` + 版本检查并先核实调用生命周期。
2. 未证明驱动初始化和退出路径没有 NPA/RPM/时钟/MMIO 副作用；名称查询引擎的无
   NPA/MMIO 证据不能外推到驱动调度或其它 16 个方法。
3. `GetClockID`/`GetClockPowerDomainID` 的输出是内部表节点指针；节点内容和生命周期
   仍需运行期证据，不能从参考头文件猜 ID 规则。
4. M2/M3、看门狗/供电/时钟/CRP/SMMU/固件加载、真实 RPM/MMIO、Data 和 boot image
   全部保持关闭。本轮没有上机、打包、刷写或修改主线。
