# Round 146（P1 §1）双固件联动反事实续：两轮 `flag4 0x100/0x200` 唤醒后 Task6 落到 `0xA6CAA set_flg(4,0x2000)`，Task1 越过 `0x81622` 后卡在 `0x81654 wai_flg(9,0x1000,2)`

- **类型**：静态/纯函数取证 + **默认关诊断开关**反事实（不改 C/H、不新增环境变量、不写自然 RAM、默认路径逐字节零改动）。仅使用 QEMU 既有诊断属性 `fr-cpu.setflg-on-pc` / `setflg-id` / `setflg-bits` 与 `fr-cpu.inject-on-pc` / `inject-on-pc-vec` / `inject-level` / `inject-set-addr` / `inject-set-mask`；A/B 双机固定零旋钮 `D300_A_UART3_MODE2_TX_ACK=1` + `D300_CTR5C_SPI_GATE_NATURAL=1`，`runtime_b=5 s`。
- **证据口径**：**诊断反事实**（`setflg-on-pc=0x0A7FC6` 每轮在 Task6 `0xA7FC6` 等待前投 `set_flg(4,0x100)`；`inject-on-pc=0x0A8FC4` 在 `0xA8FC6` 等待前投 vec `0x3E`，经 ISR `0x8129C` 调槽 `0x3F0E4=0xA95F2` 置 `flag4 0x200`），**不是** QEMU 自然外设模型，不计入自然打通；默认运行路径零改动。
- **针对条目**：`KNOWN_ISSUES.md` §一.1（P1）——承接 Round 145「Task6 改槽 `0x3F0E4=0xA95F2` 后卡 `0xA8FC6 wai_flg(4,0x200,0)`，Task1 仍卡 `0x81622 wai_flg(4,0x2000,2)`」。
- **探针**：`qemu-fr/tools/probe_r146_flag4_200_task1_unblock.py`（静态/纯函数 5 + 动态 9 + 汇总 1 = **15 PASS / 0 FAIL**）。
- **工件**：`results/analysis/artifacts/r146_flag4_200_task1_unblock/r146_flag4_200_task1_unblock.json`。

## 1. 结论

1. **Task6 的 `0xA7F10` 每轮都会先清 `flag4 0x780` 位并把槽重置回 `0xA92E8`**：
   - `0xA7F6C ldi8 4,r4`、`0xA7F6E ldi32 0xFFFFF87F,r5`、`0xA7F74 ldi8 0xD1,r12`、`0xA7F78 int #0x40`（`clr_flg(4,0xFFFFF87F)`，清 `0x780` 位），随后 `0xA7F7A ldi 0xA92E8,r0`、`0xA7F7E ldi 0x3F0E4,r12`、`0xA7F82 st` 把槽 `0x3F0E4` 重置为 `0xA92E8`。
   - 之后才在 `0xA7FC6 int #0x40` 执行 `wai_flg(4,0x780,2)`；返回点 `0xA7FC8 st` 后，`0xA7FCC ldi8 0x80,r1`、`0xA7FCE and`、`0xA7FD0 beq -> 0xA800A` 只测返回值 `bit7(0x80)`；为 0 时走 `0xA800A call 0xA8022`。
2. **`flag4 0x100` 分支会重新武装槽 `0xA95F2`，随后在 `0xA8FC6` 等待 `0x200`**：
   - `0xA8022` 在 `0xA8036 ldi 0x100,r1` + `0xA803A and` 测到 `0x100` 后走 `0xA803E..0xA8048`：`r4=0x7A2`、`r12=0xA8F58`、`call:d r12`。
   - `0xA8F58` 在 `0xA8F72 ldi 0xA95F2,r0` + `0xA8F76 ldi 0x3F0E4,r12` + `0xA8F7A st` 重写槽 `0x3F0E4=0xA95F2`，在 `0xA8F7E ldi32 0xFFFFFDFF,r5` + `0xA8F88 int #0x40` 调 `clr_flg(4,0xFFFFFDFF)`（清 `0x200` 位），最后 `0xA8FBA/BC/C0/C2/C6` 设置 `wai_flg(4,0x200,0)`，下一 PC `0xA8FC8`。
3. **真实 vec `0x3E` 在 `0xA8FC4` 到达时，ISR 会按槽 `0x3F0E4=0xA95F2` 调回调置 `flag4 0x200`**：
   - `0x8129C` ISR 在 `0x812E8 ld r8` / `0x812EE ld r8` / `0x812F0 call r0` 读 B1 条件并按槽 `0x3F0E4` 间接调用。
   - 槽回调 `0xA95F2` 在 `0xA9602 ldi 0x3F0E4,r12` + `0xA9606 st` 清槽为 0，`0xA9608 ldi8 4,r4` + `0xA960A ldi 0x200,r5` + `0xA960E ldi8 0xD0,r12` + `0xA9612 int #0x40` 执行 `set_flg(4,0x200)`，随后 `0xA9614 ret`。
   - `inject-on-pc=0x0A8FC4` 在 `0xA8FC4 extsb` 之后、`0xA8FC6` 等待之前投 vec `0x3E`；回调在等待前把 `flag4 0x200` 置好，于是 `0xA8FC6 wai_flg(4,0x200,0)` 立即返回，Task6 不会停在该等待点。
4. **两轮“`0xA7FC6` 投 `0x100` + `0xA8FC4` 投 vec `0x3E`”后，Task6 状态 1 循环落入 `0xA6CAA set_flg(4,0x2000)`**：
   - 动态日志中 `set_flg(4,0x00000100)` 恰 2 次、`注入请求 vec=0x3E` 恰 2 次、`受理中断 vec=0x3E` 恰 2 次；槽回调 `0xA95F2` 命中 2 次。
   - Task6 路径命中：`0xA6BF2` 1、`0xA6C02` 1、`0xA6C28` 1、`0xA6C50` 1、`0xA6C88` 1、`0xA6C96` 1、`0xA6CAA` 1。
   - `0xA6CAA` 命中时 `r4=4/r5=0x2000/r12=0xFFFFFFD0`，即 `set_flg(4,0x2000)`；全镜像 7 处同型写者中其余 6 处（`0xA6AFC/0xA6BBE/0xA6CDC/0xA7400/0xA8EB8/0xA9170`）动态均 0 命中，本链唯一触发 `0xA6CAA`。
5. **Task1 的 `0x81622 wai_flg(4,0x2000,2)` 已被唤醒，随后卡在新的 `0x81654 wai_flg(9,0x1000,2)`**：
   - 动态 `0x81624` 命中 1 次（`r5=4/r6=0x2000/r7=2`），说明 `0xA6CAA` 的 `set_flg(4,0x2000)` 已把 Task1 从 `0x81622` 释放；基线无开关时 `0x81624` 为 0。
   - Task1 继续执行到 `0x81654` 命中 1 次（`r5=9/r6=0x1000/r7=2`，`wai_flg(9,0x1000,2)`），而下一 PC `0x81656` 为 0 命中、桥保持 `phase=spi` → **新阻塞点 = Task1 等 `flag9 0x1000`**。
   - `0x81654` 之后静态路径（`0x81658 call 0x9F250`、`0x81660..0x81680` 的 `wai_flg(9,0x100,2)`、`0x8169C set_flg(9,0x200)`、`0x8169E call 0x82E2A` 及后续 `0x81700/0x81720/0x81732/0x818B8`）仍不可达。
6. **边界与口径**：`flag4 0x100/0x200` 的真实外部事件源、以及新阻塞 `flag9 0x1000` 的真实写入方仍未建模；本轮只证明“在既有默认关诊断开关下，Task6 的 `flag4` 两层门可被连续喂通并实际触发 `0xA6CAA` 的 `0x2000`，从而解开 Task1 `0x81622`”，不宣称自然双固件联动已打通、不改 C/H、不写自然 RAM。

## 2. 静态/纯函数核验（5 PASS）

- **S0 Task6 等待前清位/重置槽**：`0xA7F6C ldi8 4,r4`、`0xA7F6E ldi32 0xFFFFF87F,r5`、`0xA7F74 ldi8 0xD1,r12`、`0xA7F78 int u8=64`；`0xA7F7A ldi 0xA92E8,r0`、`0xA7F7E ldi 0x3F0E4,r12`、`0xA7F82 st`；`0xA7FB8 ldi 0x780,r6`、`0xA7FBC ldi8 0xD2,r12`、`0xA7FC0 ldi8 4,r5`、`0xA7FC2 ldi8 2,r7`、`0xA7FC6 int u8=64`、`0xA7FC8 st`；`0xA7FCC ldi8 0x80,r1`、`0xA7FCE and`、`0xA7FD0 beq -> 0xA800A`。
- **S1 0x100 分支**：`0xA800A call:d -> 0xA8022`；`0xA8036 ldi 0x100,r1`、`0xA803A and`、`0xA803C beq:d -> 0xA8052`；`0xA8044 ldi 0xA8F58,r12`、`0xA8048 call:d ri=12`、`0xA804C ldi 0xA819A,r12`、`0xA8050 jmp ri=12`；`0xA8F72 ldi 0xA95F2,r0`、`0xA8F76 ldi 0x3F0E4,r12`、`0xA8F7A st`、`0xA8F7E ldi32 0xFFFFFDFF,r5`、`0xA8F84 ldi8 0xD1,r12`、`0xA8F88 int u8=64`、`0xA8FBC ldi 0x200,r6`、`0xA8FC0 ldi8 0,r7`、`0xA8FC2 ldi8 0xD2,r12`、`0xA8FC6 int u8=64`、`0xA8FC8 st`。
- **S2 槽回调与 ISR**：`0xA95F2 ldi 0xB0,r4`、`0xA9600 ldi8 0,r0`、`0xA9602 ldi 0x3F0E4,r12`、`0xA9606 st`、`0xA9608 ldi8 4,r4`、`0xA960A ldi 0x200,r5`、`0xA960E ldi8 0xD0,r12`、`0xA9612 int u8=64`、`0xA9614 ret`；`0x812A6 ldi 0x3F0E0,r4`、`0x812AA ldi 0x3F0E4,r8`、`0x812E8 ld`、`0x812EE ld`、`0x812F0 call ri=0`。
- **S3 状态 1 循环与 `set_flg(4,0x2000)`**：`0xA6BF2 btsth #8,r10`、`0xA6BF4 beq -> 0xA6C02`；`0xA6C02 ldi 0xA7BBC,r12`、`0xA6C06 call`、`0xA6C08 ldi 0xA7C16,r12`、`0xA6C0C call`、`0xA6C0E btsth #8,r9`、`0xA6C10 beq:d -> 0xA6C28`；`0xA6C28 cmp #0,r11`、`0xA6C2A bne -> 0xA6C32`；`0xA6C50 bandh #7,r10`、`0xA6C52 call -> 0xA6F44`、`0xA6C54 btsth #8,r10`、`0xA6C56 beq`、`0xA6C62/0xA6C68` 调 `0xA7BBC/0xA7C16`、`0xA6C72 btstl #4,r0`、`0xA6C74 bne:d -> 0xA6C80`、`0xA6C80 ldi 6,r0`、`0xA6C84 btstl #2,r0`、`0xA6C86 bne -> 0xA6C50`；`0xA6C88..0xA6C94` 清 `0x3F00C/0x3F008`；`0xA6C96 ldi8 6,r4`、`0xA6C98 ldi8 1,r5`、`0xA6C9A ldi8 0xE5,r12`、`0xA6C9E int u8=64`；`0xA6CA0 ldi8 4,r4`、`0xA6CA2 ldi 0x2000,r5`、`0xA6CA6 ldi8 0xD0,r12`、`0xA6CAA int u8=64`、`0xA6CAC ldi 0xA6E0A,r12`、`0xA6CB0 jmp ri=12`；7 处 `0x2000` int 写者全部核验。
- **S4 纯函数**：`wai_flg mode=2` OR 语义下 `flag4 0x100/0x200/0x80/0x400` 均满足 `0x780`；`0x2000` 不满足 `0x780` 与 `0x200`；`0` 不满足。

## 3. 动态反事实（零旋钮 A/B 双机，runtime_b=5 s，既有诊断开关默认关；只读 reglog）

主反事实配置（仅 A 侧、默认关）：`fr-cpu.setflg-on-pc=0x0A7FC6`、`fr-cpu.setflg-id=4`、`fr-cpu.setflg-bits=0x100`、`fr-cpu.inject-on-pc=0x0A8FC4`、`fr-cpu.inject-on-pc-vec=0x3E`、`fr-cpu.inject-level=0x1E`、`fr-cpu.inject-set-addr=0xB0`、`fr-cpu.inject-set-mask=0x00A0`。

| 用例 | 挂点 | 观测（本轮） | 结论 |
|---|---|---|---|
| D0 | 基线：无诊断开关；挂 `0x081624` | 0 命中，`phase=spi b_count=123 xfers=110` | Task1 仍在 `0x81622` 阻塞 |
| D1 | 主配置；挂 `0xA6CAA` | 1 命中，`r4=4/r5=0x2000/r12=0xD0`；日志 `set_flg(4,0x00000100)` 2 次、`注入请求 vec=0x3E` 2 次；`phase=spi b_count=133 xfers=120` | Task6 实际执行 `set_flg(4,0x2000)` |
| D2a | 主配置；挂 `0xA6C02` | 1 命中，`phase=spi b_count=133` | 状态 1 循环重新进入 `0xA7BBC/0xA7C16` |
| D2b | 主配置；挂 `0xA6C88` | 1 命中，`phase=spi b_count=133` | 二次循环后落入 `set_flg(4,0x2000)` 段 |
| D2c | 主配置；挂 `0xA95F2` | 2 命中（`0xA95F2` 两次）；日志 `受理中断 vec=0x3E` 2 次；`phase=spi b_count=133` | 两次 vec `0x3E` 均按槽回调置 `flag4 0x200` |
| D3a | 主配置；挂 `0x081624` | 1 命中，`r5=4/r6=0x2000/r7=2`，`phase=spi b_count=133 xfers=120` | Task1 `0x81622` 被唤醒，越过 `0x81624` |
| D3b | 主配置；挂 `0x081654` | 1 命中，`r5=9/r6=0x1000/r7=2`，`phase=spi b_count=133` | Task1 到达下一等待 `wai_flg(9,0x1000,2)` |
| D3c | 主配置；挂 `0x081656` | 0 命中，`phase=spi b_count=133` | 新阻塞点 = Task1 `flag9 0x1000` |
| D4 | 主配置；分别挂 `0xA6AFC/0xA6BBE/0xA6CDC/0xA7400/0xA8EB8/0xA9170` | 6 处均 0 命中，`phase=spi`（`b_count` 34/133 波动） | 唯一触发的 `0x2000` 写者是 `0xA6CAA` |

- 主配置中 `0xA7FC6` 的 `set_flg(4,0x100)` 与 `0xA8FC4` 的 vec `0x3E` 各投 2 次，对应 Task6 两轮循环：第一轮从 `0xA7FC6` 唤醒 → `0xA800A`→`0xA8022`→`0xA8F58`（槽 `0xA95F2`，等待 `0x200`）→ `0xA8FC4` 投 vec `0x3E` → 回调置 `0x200` → `0xA8FC6` 返回；第二轮同样回到 `0xA6C02`→`0xA7BBC/0xA7C16`→`0xA7F10` 再等 `0xA7FC6`，之后落入 `0xA6C28`→`0xA6C50`→`0xA6C88`→`0xA6C96`→`0xA6CAA`。
- 所有动态证据均为**诊断反事实**；未改 C/H、未新增/改写环境变量、未写自然 RAM、未把合成事件宣称为自然外设/另一固件行为。

## 4. 既有条目更新与后续开放项

- **KNOWN_ISSUES §一.1 更新方向**：新增 R146 实证 bullet；把 P1 当前阻塞点从 R145 的「Task6 `0xA8FC6 wai_flg(4,0x200,0)` / Task1 `0x81622 wai_flg(4,0x2000,2)`」推进为「**Task1 已可越过 `0x81622`（诊断反事实下由 `0xA6CAA set_flg(4,0x2000)` 唤醒），新阻塞 = Task1 `0x81654 wai_flg(9,0x1000,2)`**」；保留“自然事件源未建模，不计自然打通”的口径。
- **后续子项**：
  1. 追查 `flag9 0x1000` 的写者与事件源（`0x81654` 等待之后的 `0x81658/0x81680/0x8169E/0x818B8` 路径不可达）。
  2. 确认 `flag4 0x100/0x200` 在自然路径中的外部来源（当前仍靠默认关 `setflg-on-pc` / `inject-on-pc` 反事实），以及 `0x8129C` ISR 触发条件与 B1 位语义。
  3. 若继续用默认关开关做后续反事实，可评估用既有 `setflg-on-pc` 在 `0x81654` 投 `flag9 0x1000` 看 Task1 下一步；需保持默认关、零回归、不伪造自然模型。