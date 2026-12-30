# Round 163：`D300_A_D582` 重武装/日志洪泛评估——finite burst 来自 ISR 内固件重写 `0x582/0x585`，非模型 pending 自环

**探针**：`qemu-fr/tools/probe_r163_d582_rearm_and_log_flood_evaluation.py`（静态 6 + 动态 8 + 汇总 1 = **15 PASS / 0 FAIL**）
**工件**：`results/analysis/artifacts/r163_d582_rearm_and_log_flood_evaluation/r163_d582_rearm_and_log_flood_evaluation.json`（12,463 bytes）
**配置**：既有 g4b 诊断组合（`D300_A_D582=1` + B 侧 TICK + `setflg-on-pc=0x81720` 等）；D582 关对照保持其余 env 不变；10 s、reglog cap=8000、并发 4；未改默认 env、未改 QEMU C 模型、未做 RAM poke、未写 RAM。

## §1 核心结论：洪泛不是模型自动重武装，而是 ISR 内固件把触发寄存器反复写回 `0x03/0x10`

R154 注释遗留的疑问是“触发位保留导致约 2.6k–2.9k 次/50 s 中断洪泛，待评估边沿/arm 清除条件”。本轮把 C 模型、vec 0x1D ISR、槽 handler 与清除块一起审计，结论如下：

1. **C 模型没有 `fired/armed` 锁存，也没有自环重武装**：`D300AD582` 只有 `int pending`；`d300_a_d582_timer_cb` 只做 `pending=0`、`regs[5] |= 0x01`、`fr_request_irq(env,0x1D,0x10)` 和一条 `LOG_UNIMP` 日志，**不调用 update、不调用 timer_mod**。再次启动 0.2 ms 定时器只能来自 `d300_a_d582_write` → `d300_a_d582_update`（`trig=(regs[3]&3==3 && regs[5]&0x10)` 且 `!pending`）。
2. **固件在 vec 0x1D 处理链里主动重写触发条件**：ISR `0x080C24` 取槽 `0x3F050` 并 call；槽 handler `0x0AE08A` 先 `call 0xAF476`、`call:d 0xAF5E2`，读 `[0x44C90]` 高 nibble：`==2` 支路在 `0xAE0F6/0xAE0FA/0xAE0FE` 调 `0xAF4A6`，并在 `0xAE100` 把 `0xAE08A` 写回槽 `0x3F050`。`0xAF4A6` 在 `0xAF558..0xAF570` 写 `[0x582]` 与 `[0x585]=0x10`，在 `0xAF5CC/0xAF5D0` 把 `[0x583]` 置 bit0；这些写每次都调用 `update`，于是重新 `timer_mod(+200000 ns)`。
3. **清除块存在，但不终止循环**：`0xAF5E2` 在 `0xAF5F0 btstl #1`（测试 `[0x44C92]`）成立时执行 `0xAF5FA..0xAF612`，清 `0x582=0`、`0x585=0`、槽 `0x3F050=0`；但同一 handler 的 state2 支路随后又在 `0xAE100` 重装槽、在 `0xAF570` 写回 `0x585=0x10`，所以“清一次就停”不成立。
4. **动态是“有限爆发”而非 50 s 线性洪泛**：本轮 10 s 各运行 `FR-A-D582` 日志 2642–2850 条；与 R154 50 s 的约 2.6k–2.9k 条同量级，说明日志数在一次 guest 阶段内达到约 2.6k–3.0k 后就停止增长（非每秒持续打印）。本轮未定位终止点（state3 `0xAE11E` 支路与 state2 支路在事件流中并存），但确认洪泛由固件重写环维持，而非 C 模型 timer 自环。
5. **关 D582 零影响**：D582 关对照 10 s 中 `0x080C24=0`、日志=0；`0xAF570` 仅 4 次基线写入（远小于开启时数千次），说明器件本身把 `0xAF4A6` 的少量基线写放大为自持环；默认关零回归。

## §2 静态检查（6/6 PASS）

| 编号 | 结论 |
|---|---|
| S1 | `D300AD582` 仅 `int pending`，无 `fired/armed`；`timer_cb` 清 pending、置 `regs[5]` bit0、`fr_request_irq(0x1D,0x10)`、打 `LOG_UNIMP "FR-A-D582"`，不调用 `update/timer_mod`；`update` 仅在写寄存器时按 `trig` 单次 `timer_mod(+200000ns)`，`!trig` 删 timer，且仅 `regs[5]&1==0` 时 `fr_cancel_irq` |
| S2 | vec 0x1D ISR `0x080C24`：`0x080C2E` 取槽地址 `0x3F050`，`0x080C32/0x080C36` 清 `[0x585]` bit0；槽非空 `0x080C40 call`，槽空 `0x080C3C beq→0x080C44 call 0x081336(ret)` |
| S3 | 槽 handler `0x0AE08A`：`0xAE098 call 0xAF476`、`0xAE09E/0xAE0A2 call:d 0xAF5E2`；`[0x44C90]` 高 nibble `==2`（`0xAE0AE cmp #2`、`0xAE0B0 bne→0xAE104`）支路 `0xAE0F6 ldi 0xAE08A → 0xAE0FA ldi 0xAF4A6 → 0xAE0FE call:d → 0xAE100 st [0x3F050]`，把 handler 自身写回槽 |
| S4 | `0xAF4A6` 入口 `0xAF4B8..0xAF4C6` 写 `[0x44C90]` 高 nibble `0x30`；`0xAF558..0xAF570` 写 `[0x582]` 16 位值、`[0x585]=0x10`；`0xAF5CC/0xAF5D0` 置 `[0x583]` bit0 并 `0xAF5D8 call 0xAF372` |
| S5 | `0xAF5E2`：`0xAF5F0 btstl #1`（`[0x44C92]`），`0xAF5F2 beq→0xAF614` 跳过清除；成立时 `0xAF5FA/0xAF5FE` 清 `0x582=0`、`0xAF600/0xAF604` 清 `0x585=0`、`0xAF60E/0xAF612` 清槽 `0x3F050=0`；该块不改变 handler 随后 state2 重装 |
| S6 | 器件仅在 `d300_env_on("D300_A_D582")` 时实例化（`nikon_d300.c:3047`）；`d300_ab_bridge.py` 无 `D300_A_D582` 注入；`FR-A-D582` 日志仅来自 `timer_cb` 逐事件 `LOG_UNIMP`，无速率限制 |

## §3 动态结果（11 个 10 s 运行：9 开 + 2 关，并发 4；全部 `phase=spi`/`error=None`）

| 观测点 | 配置 | 命中 | 日志数 | 说明 |
|---|---|---:|---:|---|
| `0x080C24`（vec1D ISR） | D582 开 | 2660 | 2660 | 1:1；每次 timer 回调一次 vec 0x1D ISR |
| `0xAE0A2`（handler 调 `0xAF5E2`） | D582 开 | 5284 | 2642 | ≈2×日志；每事件两次 handler 入口调用点（与下面两支路各≈1×一致） |
| `0xAE0FE`（state2 调 `0xAF4A6`） | D582 开 | 2678 | 2678 | 1:1；state2 重武装支路逐事件进入 |
| `0xAE11E`（state3 清槽） | D582 开 | 2649 | 2650 | 1:1；state3 分支在事件流中同样高频，槽清除点不是终止标志 |
| `0xAF568`（`[0x582] sth`） | D582 开 | 2723 | 2723 | 1:1；固件逐事件重写 `0x582` |
| `0xAF570`（`[0x585]←0x10`） | D582 开 | 2680 | 2680 | 1:1；固件逐事件重写 `0x585` 触发位 |
| `0xAF600`（清除块 `[0x585]←0`） | D582 开 | 2691 | 2691 | 1:1；清除块几乎每事件执行 |
| `0xAF612`（清除块槽 `[0x3F050]←0`） | D582 开 | 2698 | 2698 | 1:1；清槽后仍被 state2 重装 |
| `0xA7FC6`（Task6 case1 等待） | D582 开 | 1 | 2850 | Task6 只等 1 次，洪泛发生在其等待期间的主线/中断活动内 |
| `0x080C24` | D582 关对照 | 0 | 0 | 无器件无 vec 0x1D |
| `0xAF570` | D582 关对照 | 4 | 0 | 少量基线写入；无器件时不放大为自持环 |

## §4 结论边界与下一步

- **结论**：`D300_A_D582` 的日志洪泛不是 C 模型 `pending` 失效/自动重武装，也不是单纯“触发位保留”；是固件 vec 0x1D handler 内 `0xAE08A`（state2）→ `0xAF4A6` 重写 `0x582/0x585=0x10`、`0xAE100` 重装槽 `0x3F050=0xAE08A`，与 `0xAF5E2` 清除块交替执行形成的**固件重武装环**。日志数量在单次 guest 阶段内约 2.6k–3.0k 条后饱和（与 R154 50 s 口径一致），不是持续到 50 s 的线性速率。
- **对双固件联动的含义**：D582 相关的 vec 0x1D 通道现在可以判定为“固件主动周期重装的事件器件”，不应把日志洪泛当作模型缺陷直接改 C 行为；若仅需抑制日志，可在后续单独评估对 `FR-A-D582` 的 `LOG_UNIMP` 做速率限制/降级（属可观测性改动，默认关语义不变）。本轮未改动 C 模型。
- **边界**：所有动态均在既有 g4b 诊断组合（含 `setflg-on-pc=0x81720`）下取得，`setflg-on-pc` 属诊断注入而非自然硬件事件；结论不代表自然双固件联动已打通。未定位每 timer 事件两次 handler 入口的二次调度来源，也未定位有限爆发在约 2.6k–3.0k 条处的精确终止条件；未跑全量 `gate_all.sh`。
- **R164 建议**：回到 R161 主线——查清 Task6 case1 `0xA7FC6 wai_flg(4,0x780,2)` 的自然唤醒源（flag4 `0x100/0x200/0x400` 写者 / `0xA92E8` 回调链 / `0xCF4AA`），这是解除 Task4 `0xFE01` 阻塞和 G4b 自然化的共同前置。

## §5 快速验证

```bash
cd <repo-root>
python3 -u qemu-fr/tools/probe_r163_d582_rearm_and_log_flood_evaluation.py  # 15 PASS / 0 FAIL
python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools                    # 327 探针 / 77 WARN
python3 qemu-fr/tools/audit_boundaries.py                                  # env_total=595/device_vars=263/undocumented=87
python3 qemu-fr/tools/check_upload_rules.py --mode head                    # UPLOAD-RULES: PASS
```