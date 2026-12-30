# Round 205–218 逐轮速查归档（R223 整理时逐字迁出）

> 本文件逐字保留 `results/analysis/README.md` 曾收录的较早速查行（同目录相对链接无需改写）；主索引只保留最近 11 轮报告行。新增 R223 见主索引。

| 报告 | 计数 | 结论摘要 |
| --- | --- | --- |
| [r212_uart_txfifo_bind.md](r212_uart_txfifo_bind.md) | 34 PASS / 0 FAIL | P2 §4 FR80 UART1 TX FIFO 逐字节与移位寄存器电平绑定诊断模型（默认关 `D300_A_UART_TXFIFO_BIND=1`，需 DUALFIFO+UART1）：8 帧格式向量 + 非法 bit_ns + FIFO 顺序 + FSEL 路由 11 自检；16 MHz 自然 `05 00` 流量 40 enqueue/19 shift/81 flush 状态机重放 0 失配、8 MHz 反事实 2×、默认关 0 行、未开 DUALFIFO 门控 0 行 |
| [r211_b1_bit4_bit6_gate_mask_timing.md](r211_b1_bit4_bit6_gate_mask_timing.md) | 12 PASS / 0 FAIL | R211 P1 `[0xB1]` 精确掩码闭包（17 `bor*` 无 bit6、50 `band*` 4 清/46 保留、0 直接写）与一次性 vec `0x3E` IRQ 时序错配：bit4 自然置位 `0xAF470` 晚于唯一 ISR ≈2.46e9 步，无法回头放行 `0x0A92E8` |
| [r210_flag10_mode_dispatch_3f4ca.md](r210_flag10_mode_dispatch_3f4ca.md) | 8 PASS / 0 FAIL | R210 P1 flag10 五等待者共享 `0xE6CC8` 模式分派表与外部模式字节 `[0x3F4CA]` 闭包 |
| [r209_b1_bit6_external_latch_audit.md](r209_b1_bit6_external_latch_audit.md) | 9 PASS / 0 FAIL | R209 P1 `[0xB1]` bit4 固件自然置位与 bit6 外部锁存位全镜像闭包 |
| [r208_frtbe_ser560_chain.md](r208_frtbe_ser560_chain.md) | 10 PASS / 0 FAIL | R208 默认关 `D300_A_FRT_BE` 落地与 vec 0x3E→0x0A92E8 门控核验（`[0xB1]` 未置 0x50，P1 仍 OPEN） |
| [r207_writer1_flag10_4400_unlock_chain.md](r207_writer1_flag10_4400_unlock_chain.md) | 11 PASS / 0 FAIL | R207 P1 writer1 flag10 `0x4400` 双窗上游派发链闭合与 `0xADEE8` 未到达核验 |
| [r206_uart_rx_line.md](r206_uart_rx_line.md) | 29 PASS / 0 FAIL | P2 §4 FR80 UART1 连续异步 RX 线路模型（默认关 `D300_A_UART_RX_LINE=1`，需 BGR timing）：连续电平段、空闲→起始边沿与最小脉宽毛刺过滤、`ESCR:INV` 反相极性、`rx_bit_ns` 时钟偏差采样漂移与伪起始中点拒绝；13 条自检 13/13 PASS、16 MHz 4 帧逐采样点 0 失配、8 MHz 2×、`CLK_PPM=200000` 反事实、默认关 0 条 RX-LINE 行 |
| [r205_writer1_b57f8_indirect_gate_activation.md](r205_writer1_b57f8_indirect_gate_activation.md) | 12 PASS / 0 FAIL | R205 P1 `0xB57F8` 三重门非阻塞、两调用者位于 `0xADEE8` 下游，且 `0xAF750` 稀疏自然可达 |
