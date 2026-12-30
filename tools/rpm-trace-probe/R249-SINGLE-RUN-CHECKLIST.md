# R2.48 单次 RAM-only 上机待测清单（R2.49 离线判定版）

本清单只供用户明确授权后的**一次**临时启动使用；本仓库本轮没有执行任何手机命令，也没有生成或重打镜像。

## 1. 上机前校验

- 镜像：`E:/WindowsData/Project/ios16/img/ab-runs/r248-npa-token-20261231/cheeseburger-r248-A-rebs.img`
  - 大小 `81,383,424` B
  - SHA-256 `2dbf8170d1ce5ecca4f4f9f0ec094a551c42f5a774407132c5a5a1264821f377`
- FD：`2c69efd5749672cd30b7ba15092046edd073432c5230d07c7a629939943cb75c`
- DxeCore：`2fecaf3ec7eeef874f8813a91e31f3f1279c589860f53348fa35f103fe96eb44`
- 运行前执行包审计，必须全部为 true：
  `python scripts/cheeseburger_rpm_r248_package_audit.py --run-dir E:/WindowsData/Project/ios16/img/ab-runs/r248-npa-token-20261231`
- 确认回退镜像仍为 R2.47 `7a2477b7d8adcd7a220570140fac77e27829c6019ebf8f4a50249ea3d8ccea9c`，不要使用 B-main 或 R3/production 路径。
- 只允许一次 `fastboot boot` 临时启动；不刷写、不清 userdata、不重启 B、不发 RPM/SCM/SSR。

## 2. 采集

- 使用单次启动的完整 COM/串口原始日志，保留 `t=` 前缀和传输层 `tx=<n>` 标记；不要手工编辑、拼接或合并不同启动的日志。
- 启动参数必须保留 `cb-rebs=1`、`cufsroot=1`、`offline-scaler-cpu=1`、`sheng-data-persist=2`。
- 若串口出现换行但没有 `tx=` 标记，原始日志不可直接拼接；先保存原始文件并按下面判定器原样回放。

## 3. 日志判定命令

```powershell
python scripts/cheeseburger_cb_rebs_interpret.py <原始COM日志> --json > r249-judge.json
python -c "import json,sys; d=json.load(open(sys.argv[1],encoding='utf-8')); print('blocks',d['block_count'],'valid',d['capture_valid_block_count'],'ready',d['acceptance_ready_block_count']); print([(b['status'].get('first_failure'),b['status'].get('final_failure'),b['allocation_verified'],b['blockers']['hex']) for b in d['blocks'] if b.get('status')])" r249-judge.json
```

判定单个块 ready 必须同时满足：

- `block_count == 1`、`capture_valid_block_count == 1`、`acceptance_ready_block_count == 1`
- `acceptance_ready == true`，`contradictions == []`、`reasons == []`、`warnings == []`
- `status.stage == 13`、`status.first_failure == 0`、`status.final_failure == 0`
- `allocation_verified == true`，`blockers.hex == "00700000"`（只允许永久不可观测的 remote/last-access/global-exclusion 三项）
- `callback_order` 为 `npa_before_glink` 或 `glink_before_npa`；两个顺序均为有效结果，不要求固定顺序
- `tx=<n>` 标记跨行时 parser 能重连为同一逻辑行；`ctx=1` 是真实字段，不是传输标记。

## 4. 失败分支与停止条件

出现任一项立即停止并保存原始日志，不重试、不追加实验：

- 无 `CB-REBS`、`no-chosen`、slot/status 缺失、记录未 seal、事件数不足或行被截断；
- `status.fail != 0`（特别是 `STACK_RANGE=23`、`LOAD_RECORD_REJECTED=20`）、`status.final_failure != 0` 或 `efail` 缺失；
- `allocation_verified=false`，BEFORE 捕获失败，回调中释放重分配，`CONTEXT_CHANGED`，`NPA_UNFINISHED`，或任何额外 blocker；
- `nonce=0000000000000000`、状态与评估互相矛盾、同一文件出现多个启动/多个不同 boot 会话；
- 串口日志内出现无 `tx=` 标记的断行，导致 parser 报 `malformed_cb_rebs_line`/`report_incomplete`。

**设备侧已记录的可观测性缺口（R2.49）**：当前 XNU `CheeseburgerRpmEbs.h` 的 `CB-REBS slot` 行不打印 record header 的 `BootNonce`，只打印 status sidecar 的 nonce；因此把 boot A 的 slot 行与 boot B 的其余 CB-REBS 行做非零 nonce 混拼时，现有 Python parser 仍可能判 `acceptance_ready`。这不是本轮可修改主机侧能修复的解析问题，已记录为设备侧字段缺口；单次实验必须保证日志来自同一次启动且不做跨启动拼接，不能把 ready 当作独立 boot 归属证明。
