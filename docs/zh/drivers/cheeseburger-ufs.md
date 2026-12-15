# CheeseburgerUfs

`CheeseburgerUfs` 绑定一加 5（`cheeseburger`，MSM8998）的
`qcom,msm8998-ufshc` 与 `qcom,msm8998-qmp-ufs-phy` 资源，并发布实测寄存器窗口。

## 只读根存储介质

设置 `cufsroot=1` 时，控制器路径会启动私有 UTRL/UCD/DMA 队列，在 LUN 0 上校验
READ CAPACITY(10)（4096 字节逻辑块），并把整个 LUN 0 作为只写保护的
`IOBlockStorageDevice` 发布。`doAsyncReadWrite()` 只接受 `kIODirectionIn`，并将请求
分块为每命令最多 32 块的 READ(10)；该路径不发出 SCSI WRITE(10)。随后
IOStorageFamily 可建立 IOBlockStorageDriver、GUID 分区方案与 APFS provider 链，
使 `/chosen/root-matching`（`IOMedia` 的 `UUID` 属性）选择 APFS System 卷。
驱动的 `IOBlockStorageDevice` 导入符号绑定在
`scripts/data/ios16-20g81-storage-bindings.S` 中，指向固定的 20G81 prelink
`IOStorageFamily` 地址；静态 ABI 验收不能代替实际硬件 I/O 与根挂载验证。

`cufsro=1` 仍是只读传输诊断：通过 panic 屏幕报告 READ CAPACITY(10) 以及对 LBA 0/1
的 READ(10)。

## 诊断传输

热链路诊断只在启动参数
`cufs=<32 位十六进制>` 同时存在时运行。
它固定使用 LUN 0 和 4096 字节逻辑块；唯一可写目标是 `userdata_ios` 的 32 MiB
SHLOG 保留区之外、但仍在保留区边界内的最后一块，绝对 LBA `29763578`。

写入前，XNU 通过 READ(10) 读取完整 4096 字节，并逐项验证挑战校验值、启动参数中的
nonce、设备与分区名、UFS 控制器窗口、分区与尾环边界、LBA、块大小。任一不匹配都
不写入。匹配后写入 `CBRESP01` 应答，包含源码构建版本、挑战校验值、writer 已执行位
和共享的 `cheeseburger_topology_return_stage`；随后 XNU 再 READ(10) 比对。

阶段号只会在普通控制流从 `ml_parse_cpu_topology()` 返回后置位。应答阶段为 0 只能
证明 writer 执行，不能证明拓扑解析返回；只有 recovery 独立读回带 `TOPO` 阶段的应答
才是正证据。如果原挑战完全未变，因为 UFS writer 位于较晚的 IOKit，结果仍是不确定。