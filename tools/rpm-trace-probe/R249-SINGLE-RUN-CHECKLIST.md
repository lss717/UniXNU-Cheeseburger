# R2.48 单次 RAM-only 上机待测清单（R2.51 严格帧级验收版）

本清单只供用户明确授权后的**一次**临时启动使用；本轮没有执行手机命令、采集或重新打包。

## 1. 上机前校验

- 镜像：`E:/WindowsData/Project/ios16/img/ab-runs/r248-npa-token-20261231/cheeseburger-r248-A-rebs.img`
  - 大小 `81,383,424` B；SHA-256 `2dbf8170d1ce5ecca4f4f9f0ec094a551c42f5a774407132c5a5a1264821f377`
- FD `2c69efd5749672cd30b7ba15092046edd073432c5230d07c7a629939943cb75c`；DxeCore `2fecaf3ec7eeef874f8813a91e31f3f1279c589860f53348fa35f103fe96eb44`
- 运行 `python scripts/cheeseburger_rpm_r248_package_audit.py --run-dir E:/WindowsData/Project/ios16/img/ab-runs/r248-npa-token-20261231`，必须全 true。
- 确认 R2.41 `f25871aa...` 与 R2.32a `d363ff96...` 回退仍在；不要使用 B-main 或 R3/production 路径。

## 2. 采集时必须保存的原始文件

使用现有 `scripts/unixnu/log.py` 的 `log com`，每次启动使用独立文件名，并**同时**保存 raw 输出；它会另外生成文本、`.jsonl` 和 `.events.jsonl`：

```powershell
python ./unixnu log com COM11 --seconds 180 `
  --output E:\...\r251-capture.log `
  --raw-output E:\...\r251-capture.raw
```

保留并原样交给判定器：

- `r251-capture.raw`：原始 UXNL1 帧字节流（用于 CRC/边界与实际帧解析）
- `r251-capture.log.jsonl`：`boot_id/sequence/dropped_bytes/type/flags/source/payload_b64` 逐帧侧车
- `r251-capture.log.events.jsonl`：采集事件侧车；干净单次采集实际只写 `capture-start` 与 `open`，不要凭空要求不存在的 close/end 事件
- `r251-capture.log`：纯文本，仅作语义诊断，不参与严格来源验收

不要手工裁剪、拼接或合并不同启动的日志。

## 3. 严格单次验收命令

```powershell
python scripts/cheeseburger_cb_rebs_capture.py `
  E:\...\r251-capture.log.jsonl `
  --raw-frames E:\...\r251-capture.raw `
  --events-jsonl E:\...\r251-capture.log.events.jsonl `
  --json --require-strict-acceptance > r251-judge.json
```

**退出码**：

- `0`：报告生成且 `strict_acceptance.ready=true`（严格单次验收通过）；
- `2`：文件不可读/参数错误，或严格验收不满足；stderr 会列出 `strict acceptance failed: <reasons>`。缺文件、缺 raw、缺/空/错 events、额外失败块、跨 boot、丢帧、乱序/重置、重复冲突、dropped_bytes 变化、raw 不一致、schema 不完整均返回 2；
- 未带 `--require-*` 时只要报告生成即返回 0，必须查看 JSON；`--require-single-capture` 是旧的 JSONL-only 诊断兼容门，不能替代 `--require-strict-acceptance`。

严格验收必须同时满足：

- `strict_acceptance.ready=true`、`strict_acceptance_ready_block_count=1`、`block_count=1`、`capture_valid_block_count=1`、`acceptance_ready_block_count=1`、`source_consistent_block_count=1`（同一启动内唯一完整报告，无额外/失败块）
- `capture_integrity.raw_frames.provided=true`、`verified=true`、`exact_consumption=true`、`matches_jsonl=true`（原始字节由既有 `UsbStreamDecoder` 完整解析并与 JSONL 逐帧一致）
- `capture_integrity.events_sidecar.provided=true`、`ok=true`、`event_count=2`、`event_names=["capture-start","open"]`、`reconnect_observed=false`、`strict_events.ok=true`；首帧 `received_at` 不早于 `open.time`，帧时间单调
- `capture_integrity.schema_ok=true`、`single_boot=true`、`capture_sequence_ok=true`、`capture_lossless_during_capture=true`、`capture_session_ok=true`、`capture_source_ok=true`
- 唯一块的 `strict_acceptance_ready=true`、`single_capture_ready=true`、`source_consistency.source_consistent=true`，且保留连续 JSONL 帧范围、贡献帧行号、同一 `boot_id`、全局 sequence（跨 LOG/MARKER/STATUS）、块内无 dropped_bytes 变化、无 `GAP`
- 语义字段：`capture_valid=true`、`allocation_verified=true`、`status.first_failure=0`、`status.final_failure=0`、`blockers.hex=00700000`；`callback_order` 可为 `npa_before_glink` 或 `glink_before_npa`

## 4. 必须停止的分支

- 缺失/不可读 raw 或 events、空/坏 JSON/base64、缺字段、非 `usb` source、未知 type/flags；
- events 不是恰好 `capture-start`→`open`，出现 `open-failed`、`disconnect`、`port-changed`、`resolve` 或二次 `open`；
- raw 与 JSONL 不一致、未完全消费、CRC/帧边界失败；任何块内或全局 sequence gap、重复冲突、乱序/重置、跨 `boot_id`、`dropped_bytes` 变化或 `GAP`；
- 多个 CB-REBS 报告、额外失败块、`STACK_RANGE=23`、`LOAD_RECORD_REJECTED=20`、其他非零 fail/efail、BEFORE 失败、回调中释放重分配、截断或记录不全；
- 采集中间接入本身不失败：首观测 `sequence!=1` 会标 `capture_started_midstream=true`，但之后帧必须全部连续；非日志帧消耗全局 sequence，不进入 CB-REBS 文本。

## 5. 兼容性边界

- JSONL-only 诊断模式仍可用；没有 raw/events 时 `single_capture_ready` 可能为 true，但 `strict_acceptance.ready` 必为 false，原因含 `raw_frames_required` / `events_sidecar_missing`，不得用于单次验收。
- 文本模式 `python scripts/cheeseburger_cb_rebs_interpret.py <text.log> --json` 明确标为 `input_mode=text_semantic_only`、`source_consistency_checked=false`、`single_capture_ready=false`，只能作语义诊断。
- `boot_id` 是 producer 会话关联，不能替代 record header 与 status sidecar 的 nonce 比对，也不能防人为伪造；非零跨 boot 的严格拒绝仍依赖后续 XNU 输出 header nonce。本轮不改 XNU/镜像。

## 6. 既有原始 JSONL 复核

```powershell
python scripts/cheeseburger_cb_rebs_capture.py E:\WindowsData\Project\ios16\img\com-reboot-77f0645f-delayed.log.jsonl --json
```

应还原 `fail=20`（`final_failure=unknown`）、帧范围 JSONL 行 55–56 / sequence 57–58、`acceptance_ready=0`、`strict_acceptance.ready=false`；第 802 帧的 dropped_bytes 0→84 使全局 lossless=false，且缺 raw 文件，故严格验收拒绝。
