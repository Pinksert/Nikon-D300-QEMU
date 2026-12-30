# Round 235（P1 §1）`flag4 0x2000` 7 处写者归属闭合与 Task 6 `0xA7FC6` 门控取证

> 承接 R234 新卡点 `Task 1 0x81622 wai_flg(4,0x2000,2)` 与 R142/R143/R146 的回调语义：纯只读取证，不改 C/H、默认 env、RAM 或上游事件，不宣称自然双固件联动打通；P1 仍 `[OPEN]`。探针 `10 PASS / 0 FAIL`，未跑全量 `gate_all.sh`。

## 1. 结论

1. **7 处 `set_flg(4,0x2000)` 写者全部是 Task 6 私有代码，不是回调槽函数**：
   - A 镜像线性解码 233072 条，`sys_set_flg` 字段 `flag=4, pattern=0x2000` 恰 7 处：`0xA6AFC/0xA6BBE/0xA6CAA/0xA6CDC/0xA7400/0xA8EB8/0xA9170`（与 R141/R142/R146/R234 逐一一致）。
   - 全部落在 Task 6 段 `[0xA6A30,0xA9A4E)`：4 处位于 Task 6 主循环（`0xA6AFC/0xA6BBE/0xA6CAA/0xA6CDC`），3 处位于 Task 6 私有 callee：
     - `0xA7400` ← `0xA7326`（直接 `call` 引用 4 处：`0xA7294/0xA72A2/0xA7774/0xA779A`；立即数引用 1 处：`0xA8C14`；大端 4 字节指针引用 **0**）
     - `0xA8EB8` ← `0xA8DEC`（立即数引用仅 `0xA6DC2`；直接 call 0；大端指针 0）
     - `0xA9170` ← `0xA90F6`（立即数引用仅 `0xA6CEE`；直接 call 0；大端指针 0）
   - 三个私有 callee 的全部引用都在 Task 6 段内、无任何回调槽 4 字节指针注册，因此 7 个 `0x2000` 写者不能绕开 Task 6 的状态机推进。
2. **纯函数语义（µITRON `wai_flg(..., mode=2)` OR 等待）**：`flag4 0x2000` 不满足 Task 6 当前 `0xA7FC6 wai_flg(4,0x780,2)`（`0x2000 & 0x780 == 0`），仅满足 Task 1 `0x81622 wai_flg(4,0x2000,2)`；能放行 Task 6 的位是 `0x80/0x100/0x200/0x400`（由回调槽/外部事件产生）。Task 1 的等待与 Task 6 的等待不是同一组掩码，`0x2000` 无法反向解锁 Task 6。
3. **R234 同口径标准诊断底座（40 s）动态**（仅只读 reglog）：
   - Task 6 入口 `0xA6A30` 命中 **1** 次，随后停在 `0xA7FC6 wai_flg(4,0x780,2)` 命中 **1** 次（首步 `steps=203451212`，`r5=4/r6=0x780/r7=2/r12=0xFFFFFFD2`）；等待返回 `0xA7FC8` **0** 次。
   - 7 个 `set_flg(4,0x2000)` 写点全部 **0** 命中。
   - Task 1 `0x81622` 等待入口 **1** 次（首步 `steps=3421689706`），返回 `0x81624` **0** 次 → R234 新卡点独立复现。
   - 因而 R234 的“7 写者待查”答案为：**写者没有触发是因为 Task 6 尚未越过 `0xA7FC6`，而不是 7 写者中另有自然写者遗漏**。
4. **反事实（仅既有默认关 `fr-cpu.setflg-on-pc`/`inject-on-pc` 诊断开关，R146 配置，5 s）**：`set_flg(4,0x100)` 2 次、vec `0x3E` 注入 2 次后，`0xA6CAA` 命中 **1**（`steps=203496396`，`r4=4/r5=0x2000/r12=0xFFFFFFD0`）、Task 1 返回 `0x81624` 命中 **1**（`steps=3440089801`），而 `0xA6AFC` 仍 **0**。说明这些写点并非静态死码，且动态采样非恒真；但此反事实属诊断注入口，不是自然双固件联动，也不作为默认行为。

## 2. 静态证据表

| 写点 | 归属 | 引用闭合 |
| --- | --- | --- |
| `0xA6AFC` / `0xA6BBE` / `0xA6CAA` / `0xA6CDC` | Task 6 主循环 `0xA6A30` | 全部位于 `[0xA6A30,0xA9A4E)`；`r4=4,r5=0x2000,r12=0xD0,int #0x40` |
| `0xA7400` | 私有 callee `0xA7326` | call `0xA7294/0xA72A2/0xA7774/0xA779A`；imm `0xA8C14`；raw4 指针 0 |
| `0xA8EB8` | 私有 callee `0xA8DEC` | imm `0xA6DC2`；call 0；raw4 指针 0 |
| `0xA9170` | 私有 callee `0xA90F6` | imm `0xA6CEE`；call 0；raw4 指针 0 |

等待点：`0xA7FC6` = `wai_flg(4,0x780,2)`（Task 6 当前唯一等待）；`0x81622` = `wai_flg(4,0x2000,2)`，是全镜像 7 处 `wai_flg(4,0x2000,2)` 并列等待者之一（其余 `0x81C8E/0x82130/0x88132/0x8815C/0x8A864/0x8A88E`）。

## 3. 动态对照

| 用例 | 配置 | 观测 | 判据 |
| --- | --- | --- | --- |
| D0 | R234 标准底座四组（B `D300_B_TICK48=1`；A `D582/DMA208(20000us)/FRT_BE(1000us)/SER560(200us)`），40 s | 全 `phase=spi`、`error=None`；`b_count=329/395/329/327` | 采样链路正常 |
| D1 | 同上 | `0xA6A30=1`、`0xA7FC6=1`（首步 `r5=4/r6=0x780/r7=2/r12=0xFFFFFFD2`） | Task 6 进入并阻塞 |
| D2 | 同上 | 7 写点 `0xA6AFC/0xA6BBE/0xA6CAA/0xA6CDC/0xA7400/0xA8EB8/0xA9170` 全 0；`0xA7FC8=0` | Task 6 未越过等待 |
| D3 | 同上 | `0x81622=1`（首步 `steps=3421689706`，`r5=4/r6=0x2000/r7=2/r12=0xFFFFFFD2`）、`0x81624=0` | Task 1 停在 `0x81622` |
| D4 | R146 既有默认关诊断反事实，5 s | `setflg100=2`、`inject3e=2`、`0xA6CAA=1`、`0x81624=1`、`0xA6AFC=0` | 写点非死码、采样非恒真；仅 `0xA6CAA` 在此反事实命中 |

## 4. 边界与下一步

- 本轮纯只读，不改 `qemu-fr/hw/fr/` 或 `qemu-fr/target/fr/`，不新增默认 env；`setflg-on-pc`/`inject-on-pc` 仅出现在探针反事实与既有诊断开关中，默认路径逐字节零改动。
- 未跑全量 `gate_all.sh`；动静态结果均只证“7 写者属 Task 6 私有路径、标准底座全 0 命中、Task 6 阻塞在 `0xA7FC6`”，不构成自然上游事件源已补齐。
- 剩余 P1 §1 上游仍是 Task 6 `0xA7FC6` 的 `0x80/0x100/0x200/0x400` 外部门：`vec 0x25`/`[0x560].bit3`、`vec 0x11` 外设线、`vec 0x3E` 一次性 FRT IRQ 与 slot 回调 `0x3F0E4`（R143/R189/R201/R234 既有边界）。下一轮可继续从这些外部门中选一个可落地取证点，P1 仍 `[OPEN]`。

## 5. 复现

- 探针：`qemu-fr/tools/probe_r235_flag4_2000_writer_task6_gate_closure.py`（10 PASS / 0 FAIL）
- 工件：`results/analysis/artifacts/r235_flag4_2000_writer_task6_gate_closure/r235_flag4_2000_writer_task6_gate_closure.json`
- 运行：`python3 -u qemu-fr/tools/probe_r235_flag4_2000_writer_task6_gate_closure.py`
