# CheeseburgerUfs

`CheeseburgerUfs` 绑定一加 5（`cheeseburger`，MSM8998）的
`qcom,msm8998-ufshc` 与 `qcom,msm8998-qmp-ufs-phy` 资源，并发布实测寄存器窗口。

## 诊断传输

热链路诊断只在启动参数
`cheeseburger-ufs-challenge=1 cheeseburger-ufs-nonce=<32 位十六进制>` 同时存在时运行。
它固定使用 LUN 0 和 4096 字节逻辑块；唯一可写目标是 `userdata_ios` 的 32 MiB
SHLOG 保留区之外、但仍在保留区边界内的最后一块，绝对 LBA `29763578`。

写入前，XNU 通过 READ(10) 读取完整 4096 字节，并逐项验证挑战校验值、启动参数中的
nonce、设备与分区名、UFS 控制器窗口、分区和尾环边界、LBA、块大小。任一不匹配都
不写入。匹配后写入 `CBRESP01` 应答，包含源码构建版本、挑战校验值、writer 已执行位
和共享的 `cheeseburger_topology_return_stage`；随后 XNU 再 READ(10) 比对。

阶段号只会在普通控制流从 `ml_parse_cpu_topology()` 返回后置位。应答阶段为 0 只能
证明 writer 执行，不能证明拓扑解析返回；只有 recovery 独立读回带 `TOPO` 阶段的应答
才是正证据。如果原挑战完全未变，因为 UFS writer 位于较晚的 IOKit，结果仍是不确定。

该诊断不发布 `IOBlockStorageDevice`，也不声明根存储可用。
