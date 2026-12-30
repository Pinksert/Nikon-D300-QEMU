# Round 180（P1 §1）：B 侧 vec `0x18` / ICR08 自然硬件源静态审计与 tick 开关对照

## 1. 选点与结论摘要

承接 P1 断点总览首行 `B 内核 tick → cmd 0x09`（R148 诊断底座）。本轮回答
“B 侧 vec `0x18` 的自然硬件源究竟是固件未配置还是模型缺失”，用
`emu/fr_emu.py` 全镜像静态解码 `data/B3000111.bin` + `d300_cf.c` 模型核对 +
`D300_TIMER_TICK` 开关对照（40 s × 4，**9 PASS / 0 FAIL**）：

| 层 | 实证 | 判定 |
|---|---|---|
| B 固件中断级配置 | 全镜像 ICR08 `[0x448]` **唯一立即数写者** `0x040450 ldi:20 #0x440,r14` + `0x040454 ldi:8 #0x12,r0` + `0x040456 stb r0,disp8=8(@r14)` → `[0x448]=0x12`（vec `0x18` 级别 `0x12`）；无第二处 `disp8=8` 写、无 `0x448` 直接引用 | 固件已正确配置，不是配置缺失 |
| B vec `0x18` ISR | `0x04046E..0x04048E`：`stm1/stm0` + `dmovh dir9=0x27` + `call 0x040A44` + `reti`，**无 MMIO 应答** | ISR 只消费中断 |
| B 内核 tick 处理 | `0x040A44`：读 `0x68000110` 64 位软件计数器加 1，与 `0x68000118` 比较，不等则 `borh #1,@0x68000132` 置软件中断标志；**不武装任何硬件定时器** | 纯软件计数器，依赖外部周期中断 |
| QEMU B 模型 | `qemu-fr/hw/fr/d300_cf.c` 中 vec `0x18` 唯一来源为默认关 `D300_TIMER_TICK`（`cf_cmd_irq_cb`，5 ms × 20 次合成，vec `0x18`/lvl `0x08`），无硬件 RLT/16 位定时器映射 | **模型缺口**：缺一手 FR60 低页定时器寄存器依据，禁止臆断外设 |

**核心结论**：B 固件一侧已完整配置 ICR08 并具备 vec `0x18` ISR 与软件 tick
计数逻辑；P1 Task17 `0x1391F0 sys_dly_tsk(1)` → `0x19EAA6` 发 `cmd 0x09`
缺的是**周期中断硬件源**。当前 QEMU B 侧仅靠默认关 `D300_TIMER_TICK`
诊断定时器合成 vec `0x18`，因此“B 内核 tick → `cmd 0x09`”属于**模型缺口**
而非 B 固件缺口；下一动作应为一手 FR60 低页定时器寄存器映射（或确认真机
B 侧该周期中断的外部来源），不得凭猜测新增器件模型。

## 2. 静态核验（4 项）

- **S1**：`0x040450`/`0x040454`/`0x040456` 为 `[0x448]=0x12` 唯一写者（全镜像扫描 `disp8=8` 邻域 `#0x440` 恰 1 处）。
- **S2**：vec `0x18` ISR `0x04046E..0x04048E` 解码一致，无硬件应答写。
- **S3**：`0x040A44` 软件计数器解码（`0x68000110`/`0x68000118`/`0x68000132`）。
- **S4**：`d300_cf.c` 中 `s->tick_on = (ch == 0) && d300_env_on("D300_TIMER_TICK")`，
  默认 `tick_vec=0x18u`、`tick_lvl=0x08u`、`tick_ns=5 ms`、`tick_max=20`。

## 3. 动态定向核验（`probe_r180_b_vec18_icr08_source_audit.py`：**9 PASS / 0 FAIL**）

工件：`results/analysis/artifacts/r180_b_vec18_icr08_source_audit/r180_b_vec18_icr08_source_audit.json`。

底座沿用 R170/R173/R178（A g4b + `D300_A_D582=1` + `D300_A_DMA208=1` +
`D300_A_DMA208_DELAY_US=20000`）；B 侧仅切换 `D300_CF=1` 与
`D300_TIMER_TICK=1`，B 侧 `reglog-on-pc` 挂 `0x040A44` 与 `0x019EAA6`；
40 s × 4 运行（并发 4，全部 `phase=spi`/`error=None`，`b_count=356–408`），
未改 C/H、未新增环境变量、未写自然 RAM 或伪造 IRQ/flag。

- **D1**：无 `D300_TIMER_TICK` 时 `0x040A44` 与 `0x019EAA6` 均 0 命中。
- **D2**：启用 `D300_TIMER_TICK=1` 后 `0x040A44` 命中多次（最早 step 140,322）。
- **D3**：启用 `D300_TIMER_TICK=1` 后 `0x019EAA6` 发 cmd09 命中（step 5,952,771）。
- **D4**：全部 4 运行桥接保持 `phase=spi`/`error=None`。

## 4. 边界与下一步

- **性质**：静态为独立一手取证；动态中 `D300_TIMER_TICK` 为诊断合成定时器，
  底座含 `setflg-on-pc=0x81720` 与 `inject-on-pc=0x0ADEB6`，**不是自然双固件打通**。
- **仍开放**：B 侧 vec `0x18` 周期中断的一手硬件寄存器映射与真实外设来源
  （需 FR60 低页定时器手册依据）；安装后 UART1 RX 后续字节自然源（R178）；
  writer1 `0xADEE8`/`0xADFC2`；Task6 `0xA7FC6` 唤醒源。
- **已排除假设**：本轮排除“B 固件未配置 ICR08 / vec `0x18` ISR 缺失”
  与“`0x040A44` 自己武装硬件定时器”的假设，明确缺口在 QEMU B 模型侧。
- 未跑全量 `gate_all.sh`；未改 C/H、默认 env 与硬件模型。
