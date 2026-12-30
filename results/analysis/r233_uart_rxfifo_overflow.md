# Round 233 — FR80 UART1 接收 FIFO 多字节排队与满溢出默认关模型

- **轮次**：Round 233（2026-12-30）
- **针对 KNOWN_ISSUES**：§四 P2 §4「UART FIFO 多字节排队溢出回传仍开放」→ 本轮落地默认关模型并保留 `[OPEN]` 边界说明。
- **一手依据**：`docs/d300-open-source-references.md` §1 第一梯队 Cypress/Infineon MB91610 Series FR80 Hardware Manual（CM71-10148 / 002-04478 Rev.*A）Ch.24 §24.4.3 Table 24-7（SSR:ORE bit3、REC bit7 写 1 清 PE/FRE/ORE）、§24.4.7 FCR1、§24.4.8 FCR0、§24.5 Table 24-12；容量沿用 Round 92 双 FIFO 的 64 字节口径；ORE 语义沿用 Round 77 的 Table 24-7 / Fig.24-13 结论。
- **产物**：
  - 实现：`qemu-fr/hw/fr/d300_uart_rxovf.c`、`qemu-fr/hw/fr/d300_uart_rxovf.h`，接入 `qemu-fr/hw/fr/nikon_d300.c` 并加入 `qemu-fr/hw/fr/meson.build`。
  - 开关：默认关 `D300_A_UART_RXFIFO_OVF=1`（仅 A-CPU UART1，`reg_size>=16`）与自检 `D300_A_UART_RXFIFO_OVF_SELFTEST=1`；`qemu-fr/docs/device-env-vars.md(.en.md)` 已同步。
  - 探针：`qemu-fr/tools/probe_r233_uart_rxfifo_overflow.py` **15 PASS / 0 FAIL**；artifact：`results/analysis/artifacts/r233_uart_rxfifo_overflow/r233_uart_rxfifo_overflow.json`。
  - 快速回归：`--spi-selftest` 30/30 PASS、`--spi-duplex` 默认 PASS、`probe_acpu_uarts.py` 7/7 PASS、`probe_r77_uart_ssr_ore.py` 22 PASS / 0 FAIL、`probe_r212_uart_txfifo_bind.py` 34 PASS / 0 FAIL。

## 模型语义（默认关）

| 事件 | 行为 |
|---|---|
| `push` 且队列长度 < 64 | 按到达顺序入队并返回 `stored=1` |
| `push` 且队列长度 = 64 | 保留既有 64 字节、丢弃新字节、置粘滞 `ORE=1`（返回 `stored=0`，SSR bit3 置 1） |
| `pop` 且队列非空 | 按 FIFO 顺序弹出最旧字节；不清 ORE |
| SSR 写 `REC(bit7)=1` | 清 ORE；写 `0x00`/`0x7F` 不清 |
| `FCLx` 清缓冲 | 仅清 FIFO 数据与指针，不清粘滞 ORE |
| `reset` | 清缓冲、指针与 ORE |

开启后 RX 路径输出 `FR-A-UART[0x...]: RXFIFO-OVF op=push/pop/rec ...` 诊断；仅 UART1 生效，不接管既有 IRQ 仲裁、不写客户机 RAM、不伪造上游事件。默认关路径逐字节沿用原 `rx_buf[]`/`dualfifo`/ORE 逻辑。

## 静态核验（8 项）

- C/H 锚点：`#define D300_UART_RXOVF_CAP 64`、push/pop/rec/clear/selftest 声明与 Table 24-7 实现注释齐全。
- `nikon_d300.c` 默认关接线：`D300_A_UART_RXFIFO_OVF` 仅 UART1 生效，RX push/pop、SSR REC 清理与自检调用齐全。
- `meson.build` 纳入 `d300_uart_rxovf.c`；中英 env 文档同步两个变量。
- 独立 Python 规格重放：收集 64 字节、65 字节溢出丢新保旧、前缀出队 ORE 粘滞、环回顺序、REC 写 0x00/0x7F/0x80/0xFF、FCL 保留 ORE、二次溢出、reset，共 9 组样例 0 失配；10 轮满队列 push/pop 反事实无溢出。

## 动态核验（真实 `d300-a` QEMU，6 项）

| 用例 | 结果 |
|---|---|
| `RXFIFO_OVF=1 + _SELFTEST=1` | 输出 1 条 `FR-UART-RXFIFO-OVF-TEST: RESULT PASS (fails=0 cases=9)`，无 FAIL 标签 |
| 开启 + UART1 AF_UNIX 一次注入 80 字节 | 80 条 `push` 逐行重放 0 失配；前 64 条 `stored=1` 按序入队，第 65 条起 `stored=0/cnt=64/ore=1/ssr bit3=1`，结束时 `final_count=64/final_ore=true` |
| 默认关 + 同刺激 | **0 条** `RXFIFO-OVF` 诊断行；原 legacy RX 日志仍有 62 行（默认路径行为不变反事实） |

## 边界与后续

- 本轮只落地「多字节排队 + 满溢出 ORE + REC 清除」设备规格层，不改变默认路径、不接管 IRQ 仲裁，也不声称真机逐周期溢出延迟或固件实际错误恢复已闭合；`KNOWN_ISSUES.md` §4 该条保留 `[OPEN]` 并追加本轮进展。
- 未跑全量 `gate_all.sh`。
