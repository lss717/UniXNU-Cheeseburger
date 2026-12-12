# CheeseburgerUfs

`CheeseburgerUfs` 是一加 5（`cheeseburger`，MSM8998）的 UFS 发现组件。

## 当前边界

组件只匹配真实的 `qcom,msm8998-ufshc` 与 `qcom,msm8998-qmp-ufs-phy`
平台节点，验证由父节点 `reg/ranges` 解析出的寄存器窗口，并以禁止缓存的方式
映射，发布物理基地址和长度。

它不读写控制器寄存器、不取得时钟/复位/PHY 上电控制、不分配 DMA、不提交
UFS 命令、不识别 LUN、不解析 GPT，也不发布 `IOBlockStorageDevice`。因此探测
成功只表示平台资源已找到并映射，不代表 UFS 链路、存储或根卷可用。

## 后续里程碑

1. 明确板级时钟、复位和 PHY 上电的所有权。
2. 在不假设固件交接状态的前提下验证 HCE/HCS。
3. 建立请求/PRDT 环，并用 NOP 或 READ CAPACITY 验证一次真实完成。
4. 读取已知 LUN 块，核对 GPT 和 `userdata_ios` 窗口。
5. 最后才接入块设备发布和根卷挂载路径。