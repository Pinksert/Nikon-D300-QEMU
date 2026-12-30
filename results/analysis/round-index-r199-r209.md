# 逐轮报告索引（Round 199–209）

> 2026-12-30 按 `docs/DOCUMENTATION_GUIDE.md` §2 从 `results/analysis/README.md` 逐字迁出的「每轮新增」表（R199–R209）。同目录链接无需改写；原文结论零改动。

| 报告 | 计数 | 结论摘要 |
| --- | --- | --- |
| [r199_uart_rx_timing.md](r199_uart_rx_timing.md) | 23 PASS / 0 FAIL | P2 §4 FR80 UART1 自主逐位 RX 虚拟时钟采样定时引擎（默认关 `D300_A_UART_RX_TIMING=1`，需 BGR timing）：`bit_ns=round(1e9/bps)`、中点采样 `floor((2*pos+1)*bit_ns/2)`，独立 `QEMUTimer(QEMU_CLOCK_VIRTUAL)` 推进 `PLAN/SAMPLE/END`（含 `due/now`、解码数据、PE/FRE）；10 条自检（8 干净 + 2 误码反事实）、16 MHz 注入 4 帧逐采样点 0 失配、8 MHz 位周期 2× 反事实、默认关同刺激 0 条 RX-TIMING 行 |
| [r200_a_ser560_min_model.md](r200_a_ser560_min_model.md) | 9 PASS / 0 FAIL | R200 P1 A 侧默认关 `D300_A_SER560` 最小回显模型与上游可达性核验（30 s 自然链 0 笔 `[0x566]` TX 写，P1 仍 OPEN） |
| [r201_ser560_upstream_vec11_gate.md](r201_ser560_upstream_vec11_gate.md) | 9 PASS / 0 FAIL | R201 P1 vec `0x11`/`0xA9560` 上游可达性：TX 缓冲自然就绪而 vec 0x11 三 PC 全 0，缺口收敛为 vec `0x11` 事件（非自然打通） |
| [r202_a_vec11_icr01_enable_audit.md](r202_a_vec11_icr01_enable_audit.md) | 7 PASS / 0 FAIL | R202 P1 `ICR01=[0x442]=0x1A` 自然使能核验（双份初始化、0 笔禁用写），排除 ICR 禁用假设，缺口收敛为 vec `0x11` 请求线 |
| [r203_writer1_gate_closure_errata.md](r203_writer1_gate_closure_errata.md) | 11 PASS / 0 FAIL | R203 P1 writer1 门控全镜像闭包与两项勘误：R191「`0xAF342` 门控 `0xAF372`」实为 `0xAF30A` 尾块（`set_flg(10,0x2000)`）；R184/R195「`[0x44C90].bit1` 无固件写者」实有 4 处 `0xB5846 call @r12→0xB6984` 间接写者，运行期路径休眠 + `0xAE564` 活跃清零致 bit1 恒 0（非自然打通） |
| [r204_writer1_44c90_direct_window_erratum.md](r204_writer1_44c90_direct_window_erratum.md) | 7 PASS / 0 FAIL | R204 勘误 `[0x44C90].bit1` 直接窗口假阴性，独立复核间接 callee 写者链与运行期路径休眠 + 活跃清零 |
| [r205_writer1_b57f8_indirect_gate_activation.md](r205_writer1_b57f8_indirect_gate_activation.md) | 12 PASS / 0 FAIL | R205 P1 `0xB57F8` 三重门非阻塞、两调用者位于 `0xADEE8` 下游，且 `0xAF750` 稀疏自然可达 |
| [r206_uart_rx_line.md](r206_uart_rx_line.md) | 29 PASS / 0 FAIL | P2 §4 FR80 UART1 连续异步 RX 线路模型（默认关 `D300_A_UART_RX_LINE=1`，需 BGR timing）：连续电平段、空闲→起始边沿与最小脉宽毛刺过滤、`ESCR:INV` 反相极性、`rx_bit_ns` 时钟偏差采样漂移与伪起始中点拒绝；13 条自检 13/13 PASS、16 MHz 4 帧逐采样点 0 失配、8 MHz 2×、`CLK_PPM=200000` 反事实、默认关 0 条 RX-LINE 行 |
| [r207_writer1_flag10_4400_unlock_chain.md](r207_writer1_flag10_4400_unlock_chain.md) | 11 PASS / 0 FAIL | R207 P1 writer1 flag10 `0x4400` 双窗上游派发链闭合与 `0xADEE8` 未到达核验 |
| [r208_frtbe_ser560_chain.md](r208_frtbe_ser560_chain.md) | 10 PASS / 0 FAIL | R208 默认关 `D300_A_FRT_BE` 落地与 vec 0x3E→0x0A92E8 门控核验（`[0xB1]` 未置 0x50，P1 仍 OPEN） |
| [r209_b1_bit6_external_latch_audit.md](r209_b1_bit6_external_latch_audit.md) | 9 PASS / 0 FAIL | R209 P1 `[0xB1]` bit4 固件自然置位与 bit6 外部锁存位全镜像闭包 |
