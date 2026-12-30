# R2.48 单次 RAM-only 上机待测清单（R2.50 帧级判定版）

本清单只供用户明确授权后的**一次**临时启动使用；本轮没有执行任何手机命令、采集或重新打包。

## 1. 上机前校验

- 镜像：`E:/WindowsData/Project/ios16/img/ab-runs/r248-npa-token-20261231/cheeseburger-r248-A-rebs.img`
  - 大小 `81,383,424` B；SHA-256 `2dbf8170d1ce5ecca4f4f9f0ec094a551c42f5a774407132c5a5a1264821f377`
- FD `2c69efd5749672cd30b7ba15092046edd073432c5230d07c7a629939943cb75c`；DxeCore `2fecaf3ec7eeef874f8813a91e31f3f1279c589860f53348fa35f103fe96eb44`
- 运行 `python scripts/cheeseburger_rpm_r248_package_audit.py --run-dir E:/WindowsData/Project/ios16/img/ab-runs/r248-npa-token-20261231`，必须全 true。
- 确认 R2.41 `f25871aa...` 与 R2.32a `d363ff96...` 回退仍在；不要使用 B-main 或 R3/production 路径。

## 2. 采集时必须保存的原始文件

每次启动使用独立文件名，并同时保存 raw UXNL1 字节流（现有采集器会另外写文本、`.jsonl` 侧车和 `.events.jsonl`）：

```powershell
python ./unixnu log com COM11 --seconds 180 --output E:\...\r250-capture.log --raw-output E:\...\r250-capture.raw
```

保留以下文件，不要手工裁剪、拼接或合并不同启动：

- `r250-capture.raw`：原始 UXNL1 帧字节流（用于 CRC 与 JSONL 逐帧复核）
- `r250-capture.log`：纯文本（仅可作语义诊断）
- `r250-capture.log.jsonl`：逐帧 `boot_id/sequence/dropped_bytes/type/flags/payload_b64` 侧车
- `r250-capture.log.events.jsonl`：采集器连接/断开/端口变化事件

## 3. 单次来源与语义联合判定

```powershell
python scripts/cheeseburger_cb_rebs_capture.py `
  E:\...\r250-capture.log.jsonl `
  --raw-frames E:\...\r250-capture.raw `
  --events-jsonl E:\...\r250-capture.log.events.jsonl `
  --json --require-single-capture > r250-judge.json
```

**退出码**：`0` 表示报告生成成功且（因有 `--require-single-capture`）至少有一个 `single_capture_ready=true` 的块；`2` 表示文件不可读/命令参数失败，或 `--require-valid`/`--require-single-capture` 条件不成立。没有 `--require-*` 时，只要报告生成即返回 0，即使捕获不 ready；只看退出码不够，必须查看 JSON。

单个块 ready 必须同时满足：

- 语义：`acceptance_ready=true`、`capture_valid=true`、`allocation_verified=true`、`status.first_failure=0`、`status.final_failure=0`、`blockers.hex=00700000`
- 来源：`capture_integrity.schema_ok=true`、`single_boot=true`、`capture_sequence_ok=true`、`capture_lossless_during_capture=true`、`raw_frames.verified=true`、`events_sidecar.reconnect_observed=false`
- 块帧：`source_consistency.source_consistent=true`、`single_capture_ready=true`；记录中必须有连续 JSONL 帧范围、同一 `boot_id`、连续 `sequence`（全局跨 log/marker/status）、块跨帧没有 `dropped_bytes` 变化、没有 `GAP` 标记
- `callback_order` 可为 `npa_before_glink` 或 `glink_before_npa`，两种都有效

## 4. 必须停止的分支

- 缺字段/坏 JSON/坏 base64、非 `usb` source、未知 type/flags；
- 任一块内或来源检查发现 sequence gap、重复冲突、乱序/重置、跨 `boot_id`、`dropped_bytes` 变化或 `GAP` 标记；
- `raw_frames.verified=false`、JSONL 与 raw 帧不一致、events 出现 disconnect/二次 open/port-changed；
- `STACK_RANGE=23`、`LOAD_RECORD_REJECTED=20`、其他非零 `fail/efail`、状态/事件矛盾、BEFORE 失败、回调中释放重分配、截断或记录不全；
- 采集中间接入本身不失败：首个观测 `sequence!=1` 会记录 `capture_started_midstream=true`，但之后所有帧必须连续；非日志帧也占用全局 sequence，不贡献 CB-REBS 文本字节。

## 5. 文本模式边界

`python scripts/cheeseburger_cb_rebs_interpret.py <text.log> --json` 仍可作语义诊断，但其输出明确为 `input_mode=text_semantic_only`、`source_consistency_checked=false`，块级 `single_capture_ready=false`。纯文本没有 `boot_id/sequence/dropped_bytes/payload_b64`，不能作为单次来源通过。

`boot_id` 只是采集会话关联字段，不能替代 record header 与 status sidecar 的 nonce 比对，也不能防止人为伪造 JSONL。严格拒绝非零跨 boot 混拼仍需要后续 XNU 输出 record header nonce；本轮不改 XNU/镜像。

## 6. 既有原始 JSONL 复核

```powershell
python scripts/cheeseburger_cb_rebs_capture.py E:\WindowsData\Project\ios16\img\com-reboot-77f0645f-delayed.log.jsonl --json
```

应还原旧 `fail=20`（`final_failure=unknown`）、CB-REBS 帧范围 JSONL 行 55–56 / sequence 57–58、`acceptance_ready=0`；该文件 `dropped_bytes` 在 seq 802 从 0 增至 84，因此 `capture_lossless_during_capture=false`，而块 55–56 本身的来源帧仍连续且块内 dropped 不变。
