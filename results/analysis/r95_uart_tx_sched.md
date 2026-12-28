# Round 95：FR80 UART 双 FIFO TX 侧独立发送调度与 FDRQ/FTIE 策略门控（默认关）

> 日期：2026-12-28
> 基线：Round 92–94（`317ec72`）
> 性质：依据外部一手规格补全既有默认关模型层，默认路径逐字节零改动、不破坏既有 71 维 gate

## 1. 一手依据与选点

依据 [`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队 Cypress/Infineon MB91610 Series FR80 Hardware Manual（CM71-10148 / 002-04478 Rev.*A）：
- Ch.24 §24.4.7 FCR1（Table 24-9）：`FSEL` 选 TX/RX FIFO 相反编号，`FDRQ` 发送 FIFO 数据请求、`FTIE` 发送 FIFO 中断使能；
- Ch.24 §24.4.8 FCR0（Table 24-23）与 §24.21.10 Table 24-46：`FE1/FE2` 使能、`FCL1/FCL2` 独立清除；
- Ch.24 §24.5 Table 24-12：发送 FIFO 中断条件 = `FTIE && FDRQ`。

闭环 Round 92–94 报告 [`r92_uart_dualfifo.md`](r92_uart_dualfifo.md) §3 明确留空的「TX 侧 FIFO 独立发送调度未建模（`apply_fcr0` 的 `fcr1` 保留给未来 TX/RX 策略门控）」边界；沿用固件实测字节位表，不照搬手册偏移。

## 2. 实现（`d300_uart_dualfifo.c/.h` + `nikon_d300.c`）

新增 6 个纯函数与 1 个策略视图结构 `D300UartDfTxPolicy`：
- `d300_uart_df_tx_push`：TDR 写仅当选中 TX FIFO 的 `FEx=1` 且未满时入队；
- `d300_uart_df_tx_pop`：移位启动从选中 TX FIFO 弹一字节（已入队字节仍可移出）；
- `d300_uart_df_tx_fdrq`：选中 TX FIFO 使能且非空；
- `d300_uart_df_tx_irq`：`FTIE && FDRQ`；
- `d300_uart_df_tx_cleared_on_fcr0`：联合 `fcr0+fcr1` 判定该次 FCR0 写是否清/禁用当前选中 TX FIFO（真正消费此前保留的 `fcr1`）；
- `d300_uart_df_tx_policy`：一次性汇总 TX/RX 路由、FE 使能、FDRQ 与中断条件。

`nikon_d300.c` 三处接线（均仅 `u->dualfifo && u->reg_size>=16` 生效）：
1. TDR 写（`a == u->dr_off`）→ `op=tx` 入队 + 策略诊断；
2. `d300_a_uart_tx_advance()` 移位启动 → `op=tx-shift` 出队；
3. FCR0 写（`a == 0x0f`）→ `tx_clr`/`fdrq`/`irq` 联合策略诊断，并在 `tx_clr` 时清 `tx_since_fcr`。

自检从 9 组扩到 **16 组**（新增 10..16：FSEL=0/1 入队隔离、跨 FSEL 移位顺序、FE 门控、FDRQ/FTIE 反事实、FCR0 联合策略 10 例真值表）。`D300_A_UART_DUALFIFO_LOG=1` 输出扩展的 `DUALFIFO-STATE` 行；默认关沿用原单 `rx_buf[]`、TDR/TX 路径零改动。

## 3. 验证结果

- `bash tools/wsl_build.sh`（`-Werror`）：`d300_uart_dualfifo.c`、`nikon_d300.c` 重编 + 链接全绿。
- 自检：`FR-UART-DUALFIFO-TEST PASS (fails=0)`（16 组）。
- 探针 [`probe_r95_uart_tx_sched.py`](../../qemu-fr/tools/probe_r95_uart_tx_sched.py) **17 PASS / 0 FAIL**：静态 12（9 处 C 锚点、H 宏/结构、nikon 三处接线、meson、中英 env 文档、16 组自检、FSEL 路由、FE/FDRQ/FTIE 与 FSEL 切换反事实、FCR0 策略 10 例真值表）；动态 5（自检 PASS、真实 `d300-a` UART1 EEPROM 自然 `05 00` 流量、覆盖 `op=tx/tx-shift/fcr0/rx/pop` 五类、**全部 `DUALFIFO-STATE` 行（实测 109–191 条，随运行窗口波动）经独立 Python 状态机逐行重放 0 失配**〔含 `cnt1/cnt2` 演化〕、默认关 0 条诊断/0 自检零改动反事实）。artifact：`results/analysis/artifacts/r95_uart_tx_sched/r95_uart_tx_sched.json`。
- 按约定普通轮次不跑全量 `gate_all.sh`（95 < 123）。

## 4. 仍开放边界

- TX FIFO 调度为默认关诊断/策略层，未与真实发送移位寄存器电压/边沿定时引擎或引脚电气特性绑定；FSEL 在运行期由固件实际配置切换的反事实由自检/独立 Python 真值表覆盖，动态自然流量下 FCR1:FSEL 固定 `0x04`（FSEL=0）。
- 真机 Φ 与硅级时序仍未测定；`FTIE && FDRQ` 仅作诊断推导，不接管既有中断仲裁、不伪造 IRQ。

## 5. 复现命令

```bash
wsl.exe bash -lc 'cd <REPO>/qemu-fr && bash tools/wsl_build.sh'
wsl.exe bash -lc 'cd <REPO> && python3 qemu-fr/tools/probe_r95_uart_tx_sched.py'
python3 qemu-fr/tools/check_upload_rules.py
```
