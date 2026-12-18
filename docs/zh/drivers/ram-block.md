# RamBlock

先按[适配流程](/zh/porting/platform)准备板级输入、修改源码、接入构建并逐步验证。

稀疏 RAM 块存储，以及可选的持久存储回调。

[源码仓库](https://github.com/UniXNU/RamBlock).

RamBlock 将 Data 镜像发布为块设备。持久存储接口使用 native_ufs_store 回调，板级提供存储与重置策略。

## 大卷纯内存写入

明确将 Data 卷配置为纯内存的板卡可实现 `native_ram_block_volatile_big()`。
只有该显式 opt-in 存在且 `native_ufs_store_mode()` 返回 0 时，RamBlock 才会为
大型 `DBRDISK1` 种子启用按需 4 KiB 修改页。没有 opt-in、持久后端未连接或
接入失败的板卡不会自动降级为临时写入。

读取顺序为修改页、不可变种子页、零页；首次部分写先复制种子页或零页。
修改页映射有容量上限，分配失败时以真实完成字节数短完成并返回
`kIOReturnNoMemory`，`free()` 会释放所有映射和页。块驱动的既有 gate 串行化
非 direct 路径。

驱动导出实际写成功字节、拒写次数及首错码/时间，供状态页和收尾核对使用。

## 直接模式

持久存储以读写方式打开时，修改过的页只保存在存储窗口中，其余页由 seed 提供。
请求并发执行：读取不加锁，同一页的写入不会重叠，flush 会等待进行中的写入完成，
因此介质上的每个位图位都指向已落盘的页。存储提供缓存写入时以回写方式运行
（`data-fua=1` 改为直写）；自上次 flush 以来没有写入时，synchronize 不发送命令。

## 集成

组件目录记录实现范围、硬件与 OS 要求、板级依赖、源码版本、构建阶段、输出和运行时标识符。所选配置按依赖顺序运行构建命令。

```sh
./unixnu build kernel -D /path/to/device
```

[组件目录](/zh/reference/components)
