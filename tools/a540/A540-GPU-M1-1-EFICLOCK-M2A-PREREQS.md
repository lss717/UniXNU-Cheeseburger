# A540 GPU M1.1 — ClockDxe 自然调度核对与 M2a 独立记录设计

日期：2027-01-02
状态：**仅离线静态审计与主机 mock/解析负测完成；未改 DarwinBoot/XNU 运行路径、未改默认 board、未打 boot image、未调用真实协议。**
GPU 分支：`gpu/cheeseburger-a540-metal-20g81`。

## 结论先行

1. 合并后实际 FD 给出了无歧义的静态调度链：
   `SmemDxe(APRIORI 26) → DALSys(27) → HWIODxeDriver(28) → ChipInfo(29) → GlinkDxe(31) → NpaDxe(33) → ClockDxe(34)`。
   `ClockDxe` 的 DEPEX 为 `PUSH DALSys; PUSH ChipInfo; AND; END`；
   `ChipInfo` 的 DEPEX 为 `PUSH DALSys; PUSH HWIO; AND; END`；
   `DALSys` 为 `PUSH SMEM; END`；`HWIODxeDriver` 为 `PUSH DALSys; END`。
2. 实际 `Clock` 协议 PE GUID 出现于 `ClockDxe`（发布者）、`SdccDxe`、`UsbConfigDxe`；
   r233 的相同 PE 哈希还给出 `SdccDxe`/`UsbConfigDxe` 的 `LocateProtocol` 调用点。
   FD 的 DEPEX 另外声明 `I2C`、`SPI`、`SdccDxe` 依赖该 Clock 协议，三者 APRIORI 位置为
   41/40/38，均晚于 ClockDxe 34。
3. `BdsDxe` 自身也在 APRIORI 列表（56，最后一项）；DxeCore 的 `CoreDispatcher` 会
   先按 APRIORI 顺序排入并启动条目，之后再继续扫描所有 DEPEX 就绪的发现项，
   最后才由 DxeMain `gBds->Entry(gBds)` 进入 BDS。`DarwinBoot` 是带 PE32/UI、
   无 DEPEX 的 UEFI 2.0 driver，FDF 中没有强制加载命令；按 DxeCore 逻辑，它在
   DXE dispatcher 的后续扫描中自然启动，早于 BDS Entry。存在静态可达的
   `DarwinBoot::Boot()` → 最终 `GetMemoryMap`/EBS 之前的窗口。
4. **同启动实测仍未获得**：r233 B 照片/顺序只能说明旧的启动观察，当前合并后
   FD 的 COM 中没有 `ClockDxe` 调度、安装返回值或协议版本读取；因此只能把
   “自然调度 + 安装窗口”标为静态充分支持，不能标为同启动实证。
5. `FVMAIN` 的 8 B 余量不是硬上限。实际 FDF 的 `[FV.FvMain]` 为
   `BlockSize=0x40`、`NumBlocks=0`；GenFv 在 `NumBlocks=0` 时按
   `ceil(used/0x40)*0x40` 自动扩总长。外层 `FVMAIN_COMPACT` 才是固定容量
   `0x5f8000`（FD 的 `0x00008000|0x005f8000` 区域），当前对齐后仍余
   `4,961,608 B`。因此新增小记录/少量代码不以 8 B 为硬阻塞；压缩后的实际
   占用仍须每次重建实测，不能凭余量推断内容压缩比。
6. 设计了一个独立 `64 B` ADT 记录 `unixnu,eficlock-probe-v1`，不借 REBS、
   REBS 保留尾区、RPM observation、RPM boot observation、USB diag，也不新增
   启动参数；采用属性存在与否作为诊断构建门控（默认 board 不放属性）。
7. 主机 mock 证明未来最小 M2a 只需一次 `LocateProtocol(Clock GUID)` 和一次
   `UINT64` 版本读取，不调用任何 protocol table 方法、不存储/打印接口指针；
   10 项主机测试覆盖缺失、空接口、高 32 位异常的 64-bit 版本、重入、EBS 重试、
   CRC 损坏、结构损坏和 `method_calls!=0`。
8. **是否值得申请 M2a**：值得申请一个严格限定的只读 Build-only 诊断版。
   它能唯一回答“本次自然启动中 Clock 协议是否已安装并可被 DarwinBoot 查到，
   以及 UINT64 版本是否恰为 `0x0000000000010005`”。同值不证明供电、时钟、
   NPU/RPM 或后续方法可用；若这一问仍不值得占用一次实机窗口，就不应升级。

## 合并后 FD 的自然调度事实

输入：M0 后 Mac 独立工作树构建的 FD，
SHA-256 `28c6f83c743197b5257196a23f206090ceb0feda54365276eed6688b50197588`。
已与 M1 的 `ClockDxe` PE `b4020fc78a80d9335bfaf74ad7831a096c4e2a2a978a0f2b2178e132f73a0ac6`
绑定。

### APRIORI 顺序（1-based）

| 顺序 | 模块 | FFS GUID | 作用/备注 |
|---:|---|---|---|
| 26 | `SmemDxe` | `F541D663-4A48-40AA-AABF-FF158CCAE34C` | `PUSH SMEM; END`；SMEM 协议 `F4E5C7D0-D239-47CB-AACD-7F66EF763238` |
| 27 | `DALSys` | `8E9BD160-B184-11DF-94E2-0800200C9A66` | `PUSH SMEM; END`；提供 DALSys 协议 `AE37B942-457F-4C91-A196-D9669FD347A3` |
| 28 | `HWIODxeDriver` | `AF9763A2-033B-4109-8E17-56A98D380C92` | `PUSH DALSys; END`；HVIO 依赖链 |
| 29 | `ChipInfo` | `10E193DF-9966-44E7-B17C-59DD831E20FC` | `PUSH DALSys; PUSH HWIO; AND; END`；提供 ChipInfo 协议 `B0760469-970C-487A-A4B5-28DB7B45CEF1` |
| 31 | `GlinkDxe` | `7942A7EB-B7D5-4E2E-B908-831E4DE55B58` | 在 ClockDxe 前，保留旧 RPM 依赖顺序 |
| 33 | `NpaDxe` | `CB29F4D1-7F37-4692-A416-93E82E219711` | 在 ClockDxe 前通过 `DALSys && ...` 链调度 |
| **34** | **`ClockDxe`** | `4DB5DEA6-5302-4D1A-8A82-677A683B0D29` | **`PUSH DALSys; PUSH ChipInfo; AND; END`** |
| 38 | `SdccDxe` | `F10F76DB-42C1-533F-34A8-69BE24653110` | PE 中含 Clock GUID（r233 相同 PE 的 locate site 0x11228）；DEPEX 也依赖 Clock，晚于 34 |
| 39 | `PmicDxe` | `C44697D5-B4AA-4030-9749-29860844183D` | 在 ClockDxe 后；既有依赖顺序保持 |
| 40 | `SPI` | `7A32BD23-F735-4F57-AA1A-447D2FE3BE0D` | DEPEX 依赖 Clock 协议，晚于 34 |
| 41 | `I2C` | `04DE8591-D2B3-4077-BBBE-B12070094EB6` | DEPEX 依赖 Clock 协议，晚于 34 |
| 51 | `UsbConfigDxe` | `CD823A4D-7DEC-4531-AE5D-4134FA4127B8` | PE 中含 Clock GUID（r233 相同 PE 的 locate site 0x6df8） |
| 56 | `BdsDxe` | `6D33944A-EC75-4855-A54D-809C75241F6C` | APRIORI 最后一项；驱动入口安装 BDS Arch Protocol 后返回，BDS Entry 由 DxeMain 之后调用 |

表中的 `PUSH/AND/END` 由实际 FFS 的 `EFI_SECTION_DXE_DEPEX` 解码，非从字符串猜测。
实际 FD 中 `ClockDxe`、`SdccDxe`、`UsbConfigDxe` 的 PE 哈希与 r233 A 快照逐一相等，
所以“SdccDxe 0x11228 / 0x112fc / 0x11318、UsbConfigDxe 0x6df8”的旧调用点证据
与当前 PE 绑定；未在本次离线工作调用这些点。

### DxeCore 与 DarwinBoot 的静态路径

- `MdeModulePkg/Core/Dxe/Dispatcher/Dispatcher.c::CoreFwVolEventProtocolNotify` 读取
  `gAprioriGuid` 的 `EFI_SECTION_RAW` GUID 数组，把对应 `DriverEntry` 置为
  `Dependent=FALSE`、`Scheduled=TRUE` 并依次插入 `mScheduledQueue`；
  `CoreDispatcher` 先排空队列，再反复扫描 `mDiscoveredList` 直到无 `ReadyToRun`。
- `dependency.c::CoreIsSchedulable` 对 `Depex == NULL` 的 UEFI 2.0 driver 要求
  `CoreAllEfiServicesAvailable()`，然后返回 TRUE。`DarwinBoot` 实际只有 PE32/UI
  两个 section，没有 DEPEX，因此进入这一路径；它不依赖任何强制 `LoadImage` 或
  `ConnectController`。
- `MdeModulePkg/Core/Dxe/DxeMain/DxeMain.c` 在 `CoreDispatcher()` 返回后才调用
  `gBds->Entry(gBds)`。因此 ClockDxe 的 APRIORI 34 调度发生在 BDS Entry 之前；
  DarwinBoot driver entry（`DarwinBootEntry`）在 DXE dispatcher 扫描中安装
  `gUniXNULoaderProtocolGuid`；之后的 UniXNU 应用经
  `UniXNULib/Boot.c:119` locate loader、`UniXNULib/Boot.c:154` 调 `Loader->Boot`。
- `DarwinBoot.c::Boot`（当前行 1532）在行 1714 解析 ADT、行 1715 验证
  `KeepPacked`；行 1728 之后才读取 trustcache 等文件；行 2209 开始最终
  `GetMemoryMap`/EBS 重试循环；行 2272 调 `ExitBootServices`；行 2273 是成功分支。
  所以**具体插入点**为 `Boot()` 中 `AdtNode` 成功且 `KeepPacked` 校验之后、
  trustcache/addon/policy 读取之前，绝不放最终 `GetMemoryMap`/EBS 循环内部。
- 这条路径是静态可达证据，不是当前启动的实测。当前 COM/现有源码中没有 ClockDxe
  的自然加载行、`InstallMultipleProtocolInterfaces` 返回值、`LocateProtocol` 返回值
  或版本读回。r233 B 照片只能作为旧 boot 的顺序旁证，不能冒充当前启动证据。

## FVMAIN、FDF/FFS 与外层压缩容量

- FDF 实际输入哈希（构建树）：
  - `Platforms/Msm8998Pkg/Device/oneplus/cheeseburger/cheeseburger.fdf`
    SHA-256 `77726ed41d46828bf1d839a975e4d21221993e523c83846153abd7592a2dae43`
  - `BaseTools/Source/C/GenFv/GenFvInternalLib.c`
    SHA-256 `bb8a28e5368bd7ae52e442e7c97d8c23dda67038df8a37e9e0451193cf85c72b`
- FDF：FD 固定 `0x600000`（`BlockSize=0x1000`, `NumBlocks=0x600`）；外层
  `FVMAIN_COMPACT` 固定区域 `0x8000..0x600000`（大小 `0x5f8000`）；
  `FV.FvMain` 的 `BlockSize=0x40`, `NumBlocks=0`, `FvAlignment=8`。
- GenFv 源码中 `CalculateFvSize()` 在 `FvInfoPtr->Size == 0` 时计算
  `NumBlocks=ceil(CurrentOffset/BlockSize)` 并令 `Size=NumBlocks*BlockSize`；
  因此 `FVMAIN` 会随文件内容增长；`8 B` 是最后一个 FFS 对齐后到 64 B block
  边界的尾差，不是上限。
- 合并后 FD 实测：inner FV 长度 `0x662540`，81 个 FFS，最后一个
  `DarwinBoot` 文件结束 `0x662536`，8 B 对齐后 `0x662538`，再向上取到
  `0x662540`，故 `FVMAIN.Fv.txt` 报 free `8 B`。所有 81 个 FFS 起始 offset
  均 8-byte aligned。
- 外层 compact 的最后一个 FFS 是 compressed image：文件结束 `0x13cab4`，
  8 B 对齐后 `0x13cab8`；`0x5f8000 - 0x13cab8 = 0x4bb548 = 4,961,608 B`。
  这是可用的外层固定域余量；它不等于“任意新增内容都能塞入”，仍需重建核对压缩比。
- FD 固定区内除 `0x8000 + 0x5f8000 = 0x600000` 外无额外区域；ESP/payload 维度
  从上轮合并后证据复核：76 MiB OP5ESP / FAT32，空闲 19,012,608 B，默认参数
  982+NUL=983/1024（余 41 B）。本轮未重打或修改 payload/FS。

## 未来 M2a 独立记录（仅设计，未接入运行路径）

- ADT 属性：`/chosen/unixnu,eficlock-probe-v1`，精确 `64 B` 零占位。
- 与 REBS/RPM/CB-HEV/RPM observation/USB diag 完全分离；不修改 REBS 的 4608 B
  记录或其 252 B 满额保留尾区；不新增 boot argument。
- 默认关闭：默认 `board.toml` 不生成该属性，`AdtNode` 返回 `MAX_UINTN`，不调用
  `LocateProtocol`。只有未来独立 M2a 诊断构建加入该 64 B 零占位，并且
  `AdtNode` 严格确认长度为 64、位置唯一且全零时，才运行一次性探针。
- 64 B 布局（little-endian；`method_calls` 与保留字段必须为零）：

| offset | size | 字段 | 说明 |
|---:|---:|---|---|
| `0x00` | 4 | magic | ASCII `ECLK`，little-endian `0x4B4C4345` |
| `0x04` | 2 | record_version | `1` |
| `0x06` | 2 | record_size | `64` |
| `0x08` | 4 | flags | `ATTEMPTED=0x01`, `LOCATE_CALLED=0x02`, `LOCATE_SUCCESS=0x04`, `INTERFACE_NONNULL=0x08`, `VERSION_READ=0x10`, `VERSION_MATCH=0x20` |
| `0x0c` | 4 | locate_calls | 必须恰为 `1` |
| `0x10` | 8 | `EFI_STATUS` raw | `LocateProtocol` 返回值，失败时不把接口当有效 |
| `0x18` | 8 | `interface_version` UINT64 | 仅当成功且接口非空时从偏移 0 读一次；高 32 位也参与比较 |
| `0x20` | 4 | `method_calls` | 必须为 `0`（本记录永久禁止表方法调用） |
| `0x24` | 4 | reserved0 | 必须为零 |
| `0x28` | 8 | reserved1 | 必须为零 |
| `0x30` | 8 | reserved2 | 必须为零 |
| `0x38` | 4 | reserved3 | 必须为零 |
| `0x3c` | 4 | CRC32 | IEEE CRC over bytes `0x00..0x3b` |

- `flags=0x3f` 且 `status=0`、`version=0x0000000000010005`、`calls=1`、
  `method_calls=0`、保留字段为零、CRC 正确时，解析为 `ok`。
- `locate_status!=0` 且无接口：结构有效但 `protocol-missing`；
  `status=0` 且接口为空：结构有效但 `null-interface`；
  接口版本任何位不等于完整 `0x0000000000010005` 值：结构有效但 `version-mismatch`；
  这些都不算 M2a 通过。
- 记录中只有状态、版本、计数、标志和 CRC，没有任何固件指针；COM 输出也不含接口
  地址。`method_calls` 由模型/实现固定为 0，解析器对非零值 fail-closed。

### 具体插入点与事务顺序

1. 未来 M2a 获批后，在 `DarwinBoot.c::AdtNode` 增加一个输出参数，只接受
   `unixnu,eficlock-probe-v1` 的唯一 64 B 全零占位并返回 offset；重复/长度不符/
   非零占位立即使 `AdtNode` 返回 FALSE。
2. 在 `Boot()` 的 `if (!AdtNode(...))` 与 `KeepPacked` 校验成功后（当前行
   1714–1715）调用 `EficlockProbeOnce()`；它只做一次
   `gBS->LocateProtocol(&gEfiClockProtocolGuid, NULL, &iface)`，成功且接口非空时
   只读 `*(volatile UINT64 *)iface` 作为版本。**不**调用表方法、`ConnectController`、
   `LoadImage`、`LoadProtocol` 或任何 NPA/DAL 函数。
3. 该调用在最终 `GetMemoryMap`/EBS 之外；用一次性状态和固定 64 B 栈/静态缓冲
   保存已封口记录。后续再次进入 `Boot()` 不重复 `LocateProtocol`，EBS retry
   不重采样。只有成功的 `ExitBootServices` 分支才把同一记录复制到
   `Tree + EficlockProbeOffset`；失败/超时/Unsupported 均不污染 ADT，不重试。
4. 未来诊断构建只加一个零占位属性；默认构建与该源路径关闭。由于 FVMAIN 为
   `NumBlocks=0` 自动定长，代码增长需要重建量测，但不是 8 B 硬阻塞。不得把
   64 B 记录放进 REBS、RPM observation 或任何已有诊断槽。

## 最小 COM 验收行与停止条件

未来 XNU 主机/离线解析器（不是本轮运行实现）对同一启动 ADT 记录的通过行应为：

```text
CB-ECLK result=ok calls=1 flags=3f status=0000000000000000 version=0x0000000000010005 method_calls=0 crc=<8hex>
```

最小验收条件：`result=ok`、`calls=1`、`flags=3f`、`status=0000000000000000`、
`version=0x0000000000010005`、`method_calls=0`、CRC 与记录一致；记录不含指针。

任一条件出现即停止，不重试、不自动升级、更不尝试上电：

- `result=placeholder`（未写/缺记录）、`protocol-missing`（`LocateProtocol` 失败或
  `EFI_NOT_FOUND`）、`null-interface`、`version-mismatch`（包括高 32 位异常的
  `0x0000000100010005`）、`crc-mismatch`、`bad-magic`、`bad-version-or-size`、
  `nonzero-reserved`、`invalid-locate-count`、`method-called`；
- 同一 boot 出现第二次 `LocateProtocol`/重复记录/跨启动拼接、看门狗/首帧异常、
  900E、卡死、意外设备写或 COM 行出现接口地址；
- EBS 前若没有安全可用的自然调度窗口，或读接口首 8 字节不能证明仍为同一协议
  实例，直接停手。`version=0x10005` 仅证明静态描述符版本，不证明供电、时钟或
  方法可用。

## 主机侧验收与 R2.119 约束

- `tools/a540/eficlock_m1_1_audit.py`：重新从实际 FD 解析 APRIORI/DEPEX、FFS
  对齐、外层压缩余量，并校验 FDF/GenFv/DxeCore 源码事实。
- `tools/a540/eficlock_m2a_host.py`：没有固件写入口的 host mock；只模拟一次
  `LocateProtocol` 和 UINT64 版本读，提供 CRC 封口、重入阻断、EBS 成功后才复制
  和固定数字 COM 行。
- `tests/a540/test_eficlock_m1_1.py`：10 项测试；覆盖上述所有负例以及“无表方法
  调用、指针不进记录/COM、重入/EBS 重试不重复调用”。
- 已只读核对 `origin/main` 的 `499a3bab340957791797299ec041a505ebeca29b` R2.119
  报告（未合并 main）：`version_only_review_ready=false`、
  `hardware_evidence_ready=false`、`r3_authorized=false`、
  `production_gate_changed=false`；22 项条件中仍为 7 个模型真值、13 个缺失/未知、
  1 个格式阻塞。EFIClock M2a 是独立诊断，不改变任何 RPM VERSION/OPEN 门控，
  不替代 40 B cold handoff、REBS 或 FIFO 所有权证据；不跨启动拼接。
