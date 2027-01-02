# R2.52 单次 RAM-only 上机待测清单（已执行记录）

> 状态：R2.52 已于 2026-12-31 完成一次临时启动并取得 `diag-gate`/`diag-npa`。结果见 `PROGRESS.md` 与 README；本文件保留为本次执行记录，后续候选不得直接复用，需重新评审镜像与清单。

## 1. 上机前校验

- 镜像：`E:/WindowsData/Project/ios16/img/ab-runs/r252-npa-diag-20261231/cheeseburger-r252-A-rebs.img`
  - 大小 `81,383,424` B；SHA-256 `9c4be0339a69f5387514daa73993617d2f74a2689e8d4fd7706553020deee634`
- FD `5af11182298af036649887b5aca456c92c0ea8b1542a3b22091c6e37b353d355`；DxeCore PE `116f0bdd791fe167d8b7c708a1e86063d759507fbb7b06343038915f7963f6d7`
- 运行 `python scripts/cheeseburger_rpm_r252_package_audit.py --run-dir E:/WindowsData/Project/ios16/img/ab-runs/r252-npa-diag-20261231`，必须所有 summary 为 true。
- 确认 R2.48 `2dbf8170...`、R2.47 `7a2477b7...`、R2.41 `f25871aa...`、R2.32a `d363ff96...` 回退存在；不要使用 B-main 或 R3/production 路径。
- 只执行一次 `fastboot -s 16149951 boot <image>`；不刷写、不擦除 `userdata_ios`、不改 OTG、不重试。

## 2. 采集命令与必须保存的原始文件

采集前先启动 COM 监听（独立文件即可）：

```powershell
python ./unixnu log com COM11 --seconds 180 `
  --output E:\...\r252-capture.log `
  --raw-output E:\...\r252-capture.raw
```

保留：

- `r252-capture.raw`：原始 UXNL1 字节流；
- `r252-capture.log.jsonl`：逐帧 `boot_id/sequence/dropped_bytes/type/flags/source/payload_b64`；
- `r252-capture.log.events.jsonl`：采集事件（干净采集应为 `capture-start`、`open`，无重连）；
- `r252-capture.log`：纯文本，用于快速查看新 `CB-REBS diag-*` 行。

不要裁剪 raw 尾部、拼接不同启动或覆盖原文件。硬截止可能停在某个 UXNL1 帧中间；保留原始尾部，严格模式会拒绝，但这不等于丢失前面的完整帧。

## 3. 判定命令与顺序

先做完整语义判读（即使 NPA 仍失败也返回 JSON，便于看诊断）：

```powershell
python scripts/cheeseburger_cb_rebs_capture.py `
  E:\...\r252-capture.log.jsonl `
  --raw-frames E:\...\r252-capture.raw `
  --events-jsonl E:\...\r252-capture.log.events.jsonl `
  --json > r252-judge.json
```

随后再尝试严格验收：

```powershell
python scripts/cheeseburger_cb_rebs_capture.py `
  E:\...\r252-capture.log.jsonl `
  --raw-frames E:\...\r252-capture.raw `
  --events-jsonl E:\...\r252-capture.log.events.jsonl `
  --json --require-strict-acceptance > r252-strict-judge.json
```

严格模式退出 `0` 的条件与 R2.51 相同：唯一完整块、raw 精确耗尽且与 JSONL 一致、有效 events 无重连、单 boot/无丢帧、语义 `acceptance_ready=true`。退出 2 时先看 `strict_acceptance.reasons`，不得为了通过而修改 raw/events 或删日志。

## 4. R2.52 新增诊断的判读

唯一块应新增两条可选行（旧 R2.48 日志不会出现）：

```text
CB-REBS diag-gate magic=47414944 ver=1 flags=... hits=... rejects=... last=... calls=... cand=... rej=... first=... mask=... blocked=... filtered=...
CB-REBS diag-npa  ready=... failclosed=... alloc=... allocfail=... nextgen=... nextseq=... ok=... failed=... preTok=... preSample=... postTok=... postSample=...
```

- `diag-gate.cand=0` 或大量 `blocked/filtered`：目标 NPA 分配没有进入候选筛选，先查 DALSys/Npa 镜像有效时点、hook 调用时点或 size/池过滤，不能直接归因于 gate code。
- `diag-gate.cand>0` 且 `rej>0`：看 `first`（首个拒绝类别）与 `last`（gate code 原始失败码）。拒绝类别 4..11 依次表示 stack、RA0、DalsysFp、RA1、NpaFp、RA2、gate code、tracker；对应 `mask` bit 可判断是否多个阶段失败。
- `diag-npa.preTok/postTok` 非零：BEFORE 捕获 token 或 AFTER 复用 token 时已失败；看原始码（例如 6=context read、7=context allocation、8=context owner、9=context size、10=context header、16=token not valid）。
- `diag-npa.preSample/postSample` 非零：token 已捕获但样本验证/读取失败；看原始 `RpmEbsAllocSample` failure code。`0x100` 表示 context pointer 在回调边界改变了。
- `npa.ok=2 failed=0` 且 `preV=postV=1/ctx=1/allocation_verified=1`、`blockers=00700000` 时，才进入队列观测判读；即使 `empty=1` 也不能单独证明远端复位或 AP FIFO 独占。
- 任一 `diag-*` 缺失：先确认 payload 内 reader 格式、FD/DxeCore 与镜像哈希，不能把旧的 `fail=8` 当成本轮诊断结果。

## 5. 必须停止的分支

- 镜像/审计哈希不匹配、启动后不出现新 `CB-REBS diag-*`、身份/CRC/nonce 失败、`STACK_RANGE=23`、`LOAD_RECORD_REJECTED=20`、非零 `fail/efail` 或记录损坏：停止，不重试同一镜像。
- NPA `preV/postV` 仍为 0、`allocation_verified=0` 或计数含 `0xffffffff`：保持 unknown，停止；记录具体 `diag-gate`/`diag-npa` 值作为下一轮修复依据。
- 回调顺序、context、分配 generation、ev/满额/丢帧、USB 重连异常：按失败记录，保留 COM/raw/JSONL/events 后停止。
- R3/production 仍保持关闭；本清单任何结果都不授权真实的 RPM/SCM/SSR 写入、队列清零或资源投票。

## 6. 既有 R2.48 证据

R2.48 实机证据已在 `E:/WindowsData/Project/ios16/img/ab-runs/r248-ondevice-20261231/`：正常启动、`npa_before_glink`、`SEALED`/`COPIED`，但 NPA BEFORE/AFTER `fail=8`，raw 解码 3629 个完整帧、尾部 687 B 为未完成 sequence 3633 status 帧。严格验收退出 2；不得把该次局部零值当作队列为空或排空。
