# Round 183：writer1 `wai_flg(10,0x4400,2)` 的 RealOS OR 等待语义与竞争等待者纠正（P1 §1）

- **选点**：承接 R153/R157/R170 的 writer1 `0xADEE8 wai_flg(10,0x4400,2)` 缺口。R153 将 `0xAEBC4`/`0xAEC84`/`0xAED1E` 记为「flag10 `0x4400` 的三个潜在投递分支」；本轮以一手 RealOS 语义与全镜像解码校正其性质，并用同运行双 PC 采样 + 非扰动写监视量化两个自然置位源的实际窗口。
- **探针/产物**：`qemu-fr/tools/probe_r183_writer1_flag10_4400_or_wait.py` **9 PASS / 0 FAIL**（静态 4 + 动态 4 + 汇总 1）；工件 `results/analysis/artifacts/r183_writer1_flag10_4400_or_wait/r183_writer1_flag10_4400_or_wait.json`。

## 1. 静态取证（`emu/fr_emu.py` 全镜像 233,072 条指令 + 一手语义文件）

- **S1 OR 等待语义**：`qemu-fr/target/fr/d300_itron_flg.c` 头部固化 D300 Fujitsu RealOS 口径（引 `emu/frbox/itron.py`）：`TWF_ORW=0x02`、`mode&0x02 = OR 等待`；`d300_itron_flg_cond_realos(flg, waiptn, mode)` 在 `mode&2` 时判 `(flg & waiptn) != 0`，否则判 `(flg & waiptn) == waiptn`。故 `mode=2` 下 `0x4400` 任一位置位即满足等待；独立 Python 纯函数重放确认 `0x0400`/`0x4000`/`0x4400` 均满足、`0x0800` 不满足，反事实 AND 口径对 `0x0400`/`0x4000` 均不满足。
- **S2 五个并列等待者**：全镜像 `int #0x40` 中 `r12=0xD2(sys_wai_flg)/r5=10/r6=0x4400/r7=2` 恰 **5 处**——`0xADEF6`（writer1 `0xADEE8..0xADEF6`）、`0xAEC6A`（函数 `0xAEBC4`）、`0xAED10`（函数 `0xAEC84`）、`0xAEDE6`（函数 `0xAED1E`）、`0xB8010`（模式 2 分支函数 `0xB7F6E`，R150 已定位 `0xB7F6E` 为 `0xAEBAA` 表项 2）。**无一处立即数 `set_flg(10,0x4400)`**。因此 R153 所述三个「投递分支」实为与 writer1 竞争同一 flag10 等待条件的 `wai_flg` 等待者，非 flag10 生产者。
- **S3 自然置位源**：全镜像 `set_flg(10, 0x4000)` 唯一 `0xAF648`（`0xAF63E ldi:8 #10,r4` / `0xAF640 ldi:20 #0x4000,r5` / `0xAF644 ldi:8 #0xD0,r12`）；`set_flg(10, 0x0400)` 两处 `0xAF6AA`、`0xAF7B6`（后者为 R157/R170 已证的 DMA208 完成链 → vec `0x21` → `0xAF7B6`）。紧随 `0xAF6AA` 的 `0xAF6B6` 是 `set_flg(1,0x4000)`（writer2），非 flag10。
- **S4 口径纠正**：核对 R153 原文确有「三个潜在投递分支」表述；本轮据解码纠正为「五个并列 `wai_flg(10,0x4400,2)` 等待者」。

## 2. 动态取证（60 s × 3，并发 3，R173–R181 诊断底座）

底座为 g4b + `D300_A_D582=1` + `D300_A_DMA208=1` + `D300_A_DMA208_DELAY_US=20000` + B `D300_CF=1`/`D300_TIMER_TICK=1`；复用 R181 新增默认关 `fr-cpu.reglog-on-pc2`，同运行分别采样 `0xAF648` 与 `0xAF7B6`，并以 Oracle 一手 flag10 控制块 `0x045CC8` 的模式字 `0x45CD0` 做 `stw` 非扰动写监视（`stw-len=4`）。3/3 运行 `phase=spi`、`error=None`、`b_count=854–857`。

| 运行 | `0xAF648 set_flg(10,0x4000)` 步 | `0xFED42 0→0x4000` / `0xFEDD6 0x4000→0` | `0xAF7B6 set_flg(10,0x0400)` 步 | 同时置位 `0x4400` |
|---|---|---|---|---|
| same_1 | 2,786,357,314 | 2,786,357,362 / 2,884,347,612（窗长 ~97.99M 步） | 2,921,306,952 | 0 |
| same_2 | 2,782,184,720 | 2,782,184,768 / 2,879,247,593（~97.06M 步） | — | 0 |
| same_3 | 2,784,857,100 | 2,784,857,148 / 2,882,566,392（~97.71M 步） | — | 0 |

- 3/3 自然命中 `0xAF648`，寄存器均为 `r4=10/r5=0x4000/r12=0xFFFFFFD0`；内核写点 `0xFED42` 在命中后 +48 步 OR 置位 `0x45CD0: 0→0x4000`，约 97M 步后由 `clr_flg` 保留掩码写 `0xFEDD6: 0x4000→0` 清除。
- same_1 同日志另命中 `0xAF7B6`（`r4=10/r5=0x400/r12=0xFFFFFFD0`，step 2,921,306,952），位于 `0x4000` 清除之后 ~37M 步，构成与 `0xAF648` **互斥的第二个 OR 满足窗**；3/3 运行 `0x45CD0` 写序列中从未出现 `0x4000` 与 `0x0400` 同时置位（`0x4400` 同时置位数 0）。
- 这解释 R153「`0x4400` 需两个位共存」的隐含假设为何与实测不符：在 RealOS OR 语义下，`0xAF648` 的 `0x4000` 长窗（~97M 步）本身已满足 `wai_flg(10,0x4400,2)`，而 writer1 `0xADEE8` 在底座下仍为 0（R170 已证），故 writer1 的自然阻塞点仍在**上游 `[0x44C92]` bit7 / `[0x3F3FE]` bit1 门**，不在 flag10 `0x4400` 等待本身；`0xAF7B6` 的 `0x0400` 是第二独立 OR 窗而非 AND 共现条件。

## 3. 边界与下一动作

- 未改 C/H、未新增环境变量、未写自然 RAM 或伪造 IRQ/flag；底座含 g4b 诊断参数与 B 合成 tick，非自然双固件打通。
- 排除假设：①「R153 三个投递分支是 flag10 生产者」——实为并列 `wai_flg` 等待者；②「`wai_flg(10,0x4400,2)` 为 AND 等待、须 `0x4000` 与 `0x0400` 共现」——一手 RealOS 口径与动态 `0x45CD0` 序列均证为 OR 且两窗互斥；③「自然 flag10 等待从未满足」——`0xAF648` 3/3 自然满足。
- 下一动作：定向取证 writer1 上游 `[0x44C92]` bit7（置位 `0xAF4CC`、清除 `0xAF6F0`）与 `[0x3F3FE]` bit1 在 `0xAF648` 的 ~97M 步 `0x4000` 窗内为何未与 `0xADEDA` 检查点重合，以及 `[0x44C92]` bit6 / `[0x44C90]` bit1 / `[0x3F0EA]` bit1 的自然写者。
