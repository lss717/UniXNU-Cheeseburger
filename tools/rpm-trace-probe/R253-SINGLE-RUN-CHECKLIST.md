# R2.53 单次 RAM-only 上机待测清单

> 状态：R2.53 已于 2026-12-31 完成一次 `fastboot boot` 临时启动；本轮结果见下方第 6 节。本文件保留为本次执行记录，不重试 R2.53/B-main。

## 1. 上机前校验

- 镜像：`E:/WindowsData/Project/ios16/img/ab-runs/r253-npa-tracker-20261231/cheeseburger-r253-A-rebs.img`
  - 大小 `81,383,424` B；SHA-256 `d321ce925caf23c4b77ef47124d68bdaf24f00dbcc3cea24cd9efc7119560942`
- FD `6dee81f5714a869c490e2e25e481b5df93fd6f12991df7ca4f3fed3644dc03f0`；DxeCore PE `ef51258b2a01eef7b05aa83e2c0ebbc35bb9a4de1bc11de41329251e8970b831`（360,448 B）
- 运行：
  ```powershell
  python scripts/cheeseburger_rpm_r253_package_audit.py `
    --run-dir E:/WindowsData/Project/ios16/img/ab-runs/r253-npa-tracker-20261231
  ```
  必须 `image_ok/fd_ok/fd_diff_ok/payload_ok/args_ok/adj_ok/template_ok/space_ok/pack_ok/fallbacks_present` 全为 `true`；`r253-preflight.json` SHA-256 应为 `149cfa4b33c9f47b81306023bdda40df63b72fd079bc63bd6a22116a6117c2da`。
- 核对 R2.52 `9c4be033...`、R2.48 `2dbf8170...`、R2.47 `7a2477b7...`、R2.41 `f25871aa...`、R2.32a `d363ff96...` 回退存在；不要使用 B-main 或 R3/production 路径。
- 仅执行一次 `fastboot -s 16149951 boot <image>`；不刷写、不擦除 `userdata_ios`、不改 OTG、不重试；临时启动仍可能写 Data。

## 2. 采集命令与必须保存的原始文件

先启动带重连/身份匹配的 COM 采集，再执行单次 fastboot 启动：

```powershell
python ./unixnu log com COM11 --seconds 180 --identity 1209:0001 --reconnect `
  --frame-timeout 5 --finish-frame-ms 1500 `
  --output E:\WindowsData\Project\ios16\img\ab-runs\r253-ondevice\com.txt `
  --raw-output E:\WindowsData\Project\ios16\img\ab-runs\r253-ondevice\com.raw
```

`--finish-frame-ms 1500` 只在 180 秒截止且当前确有未完成 UXNL1 帧时，最多再等 1.5 秒，并且只补当前帧头部与载荷所缺字节；不会继续开启下一帧。无半帧立即结束；超时、断链、非法长度或 CRC 会明确失败并保留全部原始字节，让严格验收失败。它不删除尾字节、不修复 `dropped_bytes`，也不把不完整采集改判 lossless。

保留：

- `com.raw`：原始 UXNL1 字节流；
- `com.txt.jsonl`：逐帧 `boot_id/sequence/dropped_bytes/type/flags/source/payload_b64`；
- `com.txt.events.jsonl`：采集事件（干净采集应为 `capture-start`、`open`，无重连）；
- `com.txt`：纯文本，用于查看 `CB-REBS diag-*`。

不要裁剪 raw 尾部、拼接不同启动、删除丢包区间或覆盖原文件。

## 3. 判定命令与顺序

先跑语义/来源诊断（即使收集失败也保存 JSON）：

```powershell
python scripts/cheeseburger_cb_rebs_capture.py `
  E:\WindowsData\Project\ios16\img\ab-runs\r253-ondevice\com.txt.jsonl `
  --raw-frames E:\WindowsData\Project\ios16\img\ab-runs\r253-ondevice\com.raw `
  --events-jsonl E:\WindowsData\Project\ios16\img\ab-runs\r253-ondevice\com.txt.events.jsonl `
  --json > r253-judge.json
```

再运行严格验收：

```powershell
python scripts/cheeseburger_cb_rebs_capture.py `
  E:\WindowsData\Project\ios16\img\ab-runs\r253-ondevice\com.txt.jsonl `
  --raw-frames E:\WindowsData\Project\ios16\img\ab-runs\r253-ondevice\com.raw `
  --events-jsonl E:\WindowsData\Project\ios16\img\ab-runs\r253-ondevice\com.txt.events.jsonl `
  --json --require-strict-acceptance > r253-strict-judge.json
```

严格模式退出 0 仍需：同一启动、唯一完整块、raw 精确耗尽且与 JSONL 一致、events 无重连、无丢帧、语义 `acceptance_ready=true`。退出 2 时看 `strict_acceptance.reasons`，不得修改 raw/events 或删除尾帧来换通过。

## 4. R2.53 新增诊断的判读

唯一块在旧 `diag-gate`/`diag-npa` 之外应新增两条（旧 R2.48/R2.52 日志没有）：

```text
CB-REBS diag-tracker magic=32524944 ver=1 tv=2 cap=512 size=36944 ready=... fc=... close=... live=... peak=... gen=... seq=...
CB-REBS diag-life alloc=... allocfail=... recRej=... free=... freeUnk=... freeDbl=... reuse=... evict=... dup=... inv=...
```

判读顺序：

1. **先看身份与完整性**：`diag-tracker.magic=32524944`、`ver=1`、`tv=2`、`cap=512`、`size=36944`，且 slot CRC/status/nonce/identity/回调顺序正常。缺失或错误说明 payload/FD/reader/记录仍不匹配，停止，不把 `diag-npa` 的旧值当作新诊断。
2. **看 tracker 是否仍可用**：`fc=0` 且 `ready=1` 才允许继续。若 `fc=1`，按 `close` 区分：
   - `close=1`：512 项 LIVE 容量耗尽；
   - `close=2`：再次登记同一 LIVE 地址（应先查分配/释放配对，不能吞掉重复）；
   - `close=3`：计数边界/耗尽。
   `recRej`、`dup`、`evict`、`reuse`、`live`、`peak` 用于确认触发路径；`alloc` 是累计成功数，不能单独当作当前 LIVE 数。任一 `fc=1` 都停止，不解释后续 NPA 队列。
3. **看 NPA 采样**：正常应 `preTok=0`、`postTok=0`；只有 `ok=2`、`failed=0`、`preSample=0`、`postSample=0`、`preV=postV=1`、`ctx=1`、`allocation_verified=1` 且计数无 `0xffffffff`，才可读取 NPA 前后计数。
4. **区分临界状态**：`close=0` 但 `live` 接近 512 时说明预算紧张；`evict>0` 说明复用了已释放 tombstone，不等同于淘汰 LIVE；`recRej=0` 才说明没有登记拒绝。R2.52 的 `267 candidates / 128 hits / 139 rejects` 是候选量上界参考，不是要求现场精确重现的固定轨迹。
5. **证据上限**：即使 `allocation_verified=1`、NPA 四队列为空，也只说明该回调边界的 NPA 观察；不能单独证明远端 RPM 已复位、前级已退出或 AP FIFO 全局独占。

## 5. 必须停止的分支

- 镜像/审计哈希不匹配、启动后没有新的 `diag-tracker`/`diag-life`、身份/CRC/nonce 失败、`STACK_RANGE=23`、`LOAD_RECORD_REJECTED=20`、非零 `fail/efail` 或任何记录损坏：停止，不重试同一镜像。
- `fc=1`、`preSample/postSample` 非零、`preV/postV` 仍为 0、`allocation_verified=0`、`ctx=0` 或计数含 `0xffffffff`：保持 unknown，保留 COM/raw/JSONL/events 和首错，停止，不把零值当作空队列。
- 启动出现 `900E`、panic、watchdog、无法进入桌面，或 COM 断链/重连、明显丢包：记录首个分歧，不重复启动；R3/production 保持关闭。
- 任何结果都不授权真实 RPM/SCM/SSR 写入、清队列/索引、资源投票、供电或引脚改动；不自动切回 Android，不重试 B-main。


## 6. 本次 R2.53 实机结果（2026-12-31，已执行）

- 启动：`fastboot -s 16149951 boot` 一次，`fastboot-boot.err` 记录 Sending/Booting/Finished 均成功；进入 XNU，出现 `SHNGROOT`、`Got boot device`、`launchd`、`Early boot complete`、`SpringBoard`。未见内核 panic、900E 或自动重启回 Android；采集结束时 COM11 仍在线。与 R2.52 类似，`watchdogd`/`locationd` 等用户态进程有重复 `Too many corpses` 日志，单列为系统背景，不误称内核 watchdog timeout。
- CB-REBS：`slot state=2 events=6 4608 B`，CRC `f8033872/f8033872`；status `SEALED fail=0 efail=0 cb=f rec=2 ev=6 darwin=COPIED dfail=0 nonce=0df7b7035933220f`；`acceptance_ready=true`、`callback_order=npa_before_glink`、`allocation_verified=true`、`blockers=00700000`。
- NPA：BEFORE/AFTER 均 `0,0,0,50`，waiter `0`，msg `3`，`preV=postV=1`、`ctx=1`；只能说明该 EBS 回调边界的局部 NPA 观察，不能证明远端复位、前级退出或 AP FIFO 独占。
- 诊断：
  - `diag-gate magic=47414944 ver=1 flags=1 hits=257 rejects=2 last=22 calls=32300 cand=267 rej=10 first=10 mask=00000210 blocked=535 filtered=31498`
  - `diag-npa ready=1 failclosed=0 alloc=257 allocfail=0 nextgen=258 nextseq=258 ok=2 failed=0 preTok=0 preSample=0 postTok=0 postSample=0`
  - `diag-tracker magic=32524944 ver=1 tv=2 cap=512 size=36944 ready=1 fc=0 close=0 live=257 peak=257 gen=258 seq=258`
  - `diag-life alloc=257 allocfail=0 recRej=0 free=0 freeUnk=26607 freeDbl=0 reuse=0 evict=0 dup=0 inv=0`
- 采集：单 boot `48858331`，seq 3..4150，共 4148 帧（1237 LOG、41 marker、2870 status）；无 sequence gap、无 `dropped_bytes` 变化、无重连。`--finish-frame-ms 1500` 完成当前帧后保留 21 B 的下一帧半头，故语义判读退出 0，严格来源验收退出 2（`raw_frames_not_verified`、`block_source_not_consistent`、`raw_frames_mismatch`）；不得裁剪 raw。
- 证据：`E:/WindowsData/Project/ios16/img/ab-runs/r253-ondevice-20261231/`。`com.raw` SHA-256 `fd9bb9e00fd5fa71d341aff761eb9cde903940517e316f2ad1cdf93cd592f37f`；`com.txt.jsonl` `655c7942f5e464dee070330c42076c6958678d82a86a92bfa048f5d6eb5c8ce9`；judge JSON `31cd93e7a750ea128c55320ea25835bba1a58c4d4af9f5c7ae86f0bd11787c80`。
- 停止：本轮不重试 R2.53；保留 R2.52/R2.48/R2.47/R2.41/R2.32a 回退，R3/production 继续关闭，不因局部快照为空而执行 RPM/SCM/SSR、清队列或供电修改。
