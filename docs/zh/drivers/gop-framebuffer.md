# GopFramebuffer

::: warning LLM-Docs 进度与 PR 同步要求
修改 `GopFramebuffer` 或提交显示与直扫相关 PR 前，先查阅 [UniXNU/LLM-Docs](https://github.com/UniXNU/LLM-Docs) 中的当前进度、启动参数、直扫不变量和已知边界。提交 GPU 或显示栈相关 PR 时必须按 [CONTRIBUTING.md](https://github.com/UniXNU/LLM-Docs/blob/main/CONTRIBUTING.md) 同步更新 `UniXNU/LLM-Docs` 并在两个 PR 中互链。
:::

先按[适配流程](/zh/porting/display)准备板级输入、修改源码、接入构建并逐步验证。

使用固件 GOP 交接的 framebuffer 呈现。

[源码仓库](https://github.com/UniXNU/GopFramebuffer).

实现通过 PE_current_console 读取固件 framebuffer，并集成所选 MobileFramebuffer ABI。板级接口提供显示策略和 GPU scanout 集成。

直接显示路径在首次成功查询 GPU fence 时固定该次交换的等待目标。锁忙或查询不可用时，间隔 200 微秒重试。等待达到 250 毫秒时记录慢帧并继续等待。目标完成或交换取消前，屏幕保留上一帧；取消交换会清理重试定时器和等待目标。

## 传统 CPU 帧采样

Cheeseburger 传统 CPU 后端默认关闭整页诊断覆盖层和测试图案，只在左上角保留
紧凑心跳。心跳显示传输/退休计数，以及 32×32 源和目标采样：非黑百分比、
帧间内容变化次数和采样状态。采样按源格式与双方真实行距进行，避开诊断矩形，
在 CPU 拷贝前采源、成功后采目标，并用摘要计数而不分配整帧缓冲。若极小心跳
与传输重叠，诊断绘制 epoch 会把该次目标采样标为不可用而不是当作真实像素。

`MobileGestaltHelper` 只被观察而不会被强制常驻；最近退出次数、原始 `rv`、
reason namespace 和 reason code 会导出并显示在紧凑块中。

## 集成

组件目录记录实现范围、硬件与 OS 要求、板级依赖、源码版本、构建阶段、输出和运行时标识符。所选配置按依赖顺序运行构建命令。

```sh
./unixnu build kernel -D /path/to/device
```

[组件目录](/zh/reference/components)

帧诊断保留分配、命令、完成处理及 GPU、显示时间线，像素抓取关闭。使用方法见 [GPU 帧诊断](/zh/porting/gpu-diagnostics)。

帧诊断从已准备好的直接显示槽位读取物理地址。验证阶段尚未映射时记录零地址，提交切换时补充映射地址。诊断观察代码不准备描述符，也不查询其物理段。
