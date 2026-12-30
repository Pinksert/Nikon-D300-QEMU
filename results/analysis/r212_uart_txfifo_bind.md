# Round 212：FR80 UART1 TX FIFO 逐字节与移位寄存器电平绑定模型

## 1. 选点与依据

- **KNOWN_ISSUES 条目**：`KNOWN_ISSUES.md` §一 P2 §4「串口 / SER50 / UART」仍开放项中的 **TX FIFO 逐字节与移位寄存器电平绑定**。
- **一手规格**：[`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队 Cypress/Infineon MB91610 Series FR80 Hardware Manual（CM71-10148 / 002-04478 Rev.*A）：
  - Ch.24 §24.4.7 FCR1:FSEL（选中 TX FIFO）；
  - Ch.24 §24.4.8 FCR0:FE1/FE2/FCL1/FCL2（TX FIFO 使能与清除）；
  - Ch.24 §24.5.3 Fig.24-16/24-17（一帧 = 起始 + 数据 + 可选校验 + 1..4 停止）；
  - Ch.24 §24.4.2 Table 24-6（SMR:MD/BDS）、§24.4.4 Table 24-8（ESCR:INV/L/PEN/P/ESBL）、§24.6 Fig.24-21（NRZ / inverted NRZ）。
- **与既有轮次关系**：承接 Round 84 逐位 NRZ/INV 波形（`d300_uart_wave.c`）、Round 92 双 FIFO 独立缓冲与 Round 95 TX 调度（`d300_uart_dualfifo.c`），不改变已完成的 BGR 分频、第三方交叉校验、异步过采样下限、UART FIFO 相等匹配、BSM、ICR 重复等结论。

## 2. 模型与默认关接线

新增 `qemu-fr/hw/fr/d300_uart_txfifo_bind.c/.h`，仅在显式开关下启用：

- `D300_A_UART_TXFIFO_BIND=1`：仅 A-CPU UART1（`reg_size>=16`）且 `D300_A_UART_DUALFIFO=1` 生效；观测自然 TX 移位事件还需 `D300_A_UART_TX=1`，位宽换算需 `D300_A_UART_BGR_TIMING=1`。
- `D300_A_UART_TXFIFO_BIND_SELFTEST=1`：设备初始化时经真实纯函数重放 11 条自检，输出 `FR-UART-TXFIFO-BIND-TEST ... PASS|FAIL`。
- 默认 `txfifo_bind==0` 时 `nikon_d300.c` 继续走原 `d300_uart_df_tx_pop()` 与既有 FCR0/TDR 路径，逐字节零改动；模型不接管 IRQ、不改 RAM/字节流、不创建新定时器。

纯函数 API：

- `d300_uart_txb_plan_frame(smr, escr, data, bit_ns, fifo_id, queue_before, queue_after, start_ns, plan)`：按 Table 24-6/24-8 生成 `level_bits[]`、空格分隔 `levels[]`、`nbits`、`frame_ns=nbits*bit_ns`、`end_ns=start_ns+frame_ns`；`bit_ns<=0` 或非法数据位宽编码返回无效计划。
- `d300_uart_txb_shift_plan(df, fcr1, smr, escr, bit_ns, start_ns, plan)`：按 `fcr1:FSEL` 选中 FIFO 弹出 1 字节并构建完整移位帧；返回 `0`（空 FIFO）/`1`（已弹出但时序非法）/`2`（有效绑定）。
- `d300_uart_txb_selftest()`：8 条帧格式向量 + 非法 `bit_ns` 反事实 + TX FIFO 先入先出顺序 + FSEL 路由。

`nikon_d300.c` 诊断日志（仅 `D300_A_UART_TXFIFO_BIND=1`）：

- `TXFIFO-BIND op=enqueue fifo=... byte=... fcr0=... fcr1=... pushed=... cnt1=... cnt2=...`
- `TXFIFO-BIND op=shift fifo=... byte=... smr=... escr=... popped=1 q_before=... q_after=... bps=... bit_ns=... bits=... frame_ns=... start_ns=... end_ns=... levels=[...]`
- 空队列移位记录 `popped=0 bits=0`；FCR0 清除记录 `op=flush ... tx_clr=... cnt1=... cnt2=...`。

## 3. 自检向量（11 条）

8 条帧格式向量（期望值独立取自 MB91610 Ch.24 逐位推导）：

| tag | SMR/ESCR | 数据 | bit_ns | 位数 | 帧长 | 逐位电平 |
|---|---|---|---|---|---|---|
| `8n1_0x55_1m` | `0x00/0x00` | `0x55` | 1000 | 10 | 10000 | `0 1 0 1 0 1 0 1 0 1` |
| `8n1_0xa3_1m` | `0x00/0x00` | `0xA3` | 1000 | 10 | 10000 | `0 1 1 0 0 0 1 0 1 1` |
| `8e2_0xff_1m` | `0x10/0x10` | `0xFF` | 1000 | 12 | 12000 | `0 1 1 1 1 1 1 1 1 0 1 1` |
| `8n1_0x55_inv_500ns` | `0x00/0x20` | `0x55` | 500 | 10 | 5000 | `1 0 1 0 1 0 1 0 1 0` |
| `7o1_0x55_1m` | `0x00/0x1B` | `0x55` | 1000 | 10 | 10000 | `0 1 0 1 0 1 0 1 1 1` |
| `m2_9bit_msb_2stop` | `0x54/0x04` | `0x1FF` | 1000 | 12 | 12000 | `0 1 1 1 1 1 1 1 1 1 1 1` |
| `5n1_0x1a_1m` | `0x00/0x01` | `0x1A` | 1000 | 7 | 7000 | `0 0 1 0 1 1 1` |
| `8o1_0x00_inv_1m` | `0x00/0x38` | `0x00` | 1000 | 11 | 11000 | `1 1 1 1 1 1 1 1 1 0 0` |

反事实/队列向量：

- `invalid_bit_ns`：`bit_ns=0` 返回 `rc=0 valid=0`，不伪称有效帧。
- `queue_order`：入队 `[0x55, 0xA3]` 后两次 `shift_plan` 依次弹出 `0x55`（`q_before=2/q_after=1`）与 `0xA3`（`1→0`），第三次返回 0。
- `fsel_route`：FIFO1 入 `0x11`、FIFO2 入 `0x22`，`fcr1=0x01` 弹出 `0x22(fifo2)`，`fcr1=0x00` 弹出 `0x11(fifo1)`。

## 4. 动态实测（真实 `qemu-system-fr -M d300-a`）

`qemu-fr/tools/probe_r212_uart_txfifo_bind.py` **34 PASS / 0 FAIL**：

- **自检**：`D300_A_UART_TXFIFO_BIND=1` + `_SELFTEST=1`，11 条 `FR-UART-TXFIFO-BIND-TEST` 全部 PASS，前 8 条逐位电平/位数/帧长与独立 Python 规格 0 失配；非法 `bit_ns`、FIFO 顺序、FSEL 路由三条反事实均按预期输出。
- **16 MHz 自然串口流量**：服务器以 `05 00 → 11 22` 应答，日志出现 40 次 enqueue、19 次 shift、81 次 flush、0 invalid/underflow；独立 Python 双 FIFO 状态机重放 `enqueue/shift/flush` **0 失配**。首次 shift 绑定 `byte=0x05`、自然固件 `SMR=0x4f/ESCR=0x00`（MSB-first）、`bps=1000000`、`bit_ns=1000`、`bits=10`、`frame_ns=10000`、`levels=[0 0 0 0 0 0 1 0 1 1]`、`q_before=2/q_after=1`、`end_ns=start_ns+10000`；enqueue 字节序列为 `0x05,0x00` 循环。
- **8 MHz 反事实**：`D300_A_UART_CLK_HZ=8000000` 下首帧 `bps=500000`、`bit_ns=2000`、`frame_ns=20000`，`bit_ns/frame_ns` 精确为 16 MHz 的 2 倍而逐位电平 `levels` 不变；状态机重放同样 0 失配。
- **默认关对照**：不设 `D300_A_UART_TXFIFO_BIND`、同刺激仍出现 6 条 `DUALFIFO-STATE op=tx-shift` 与 12 条 `: tx 0x` 日志，但 `TXFIFO-BIND` 行数为 **0**（默认路径零改动）。
- **未开 DUALFIFO 门控反事实**：`D300_A_UART_TXFIFO_BIND=1` 且 `D300_A_UART_DUALFIFO=0` 时 `TXFIFO-BIND` 行数为 **0**，确认模型不脱离双 FIFO 独立生效。

## 5. 快速验证与边界

- 构建：`bash qemu-fr/tools/wsl_build.sh`（`-Werror`）通过。
- 快速回归：`--spi-selftest` **30/30 PASS**、`--spi-duplex` PASS、`probe_acpu_uarts.py` **7/7 PASS**、`probe_r95_uart_tx_sched.py` **17 PASS**、`probe_r84_uart_wave.py` **21 PASS**、`probe_r206_uart_rx_line.py` **29 PASS**；`audit_assertions.py` PASS、`audit_boundaries.py` 通过、`audit_docs.py` 0 断链/0 超限/0 重复标题；**未跑全量 `gate_all.sh`**。
- **边界**：本模型为诊断级字节—移位帧绑定与虚拟时钟规划，不驱动真实引脚、不改变客户机 FIFO 弹出结果/IRQ/RAM/字节流；TDR 写不自动推进多字节移位队列（自然固件每个事务只弹首字节后清理）；真机 Φ 未测定、硅级电压/停止位电气时序、FIFO 多字节排队溢出回传仍开放，§一 P2 §4 串口条目保持 `[OPEN]`。

## 6. 产物

- `qemu-fr/hw/fr/d300_uart_txfifo_bind.c`
- `qemu-fr/hw/fr/d300_uart_txfifo_bind.h`
- `qemu-fr/tools/probe_r212_uart_txfifo_bind.py`
- `results/analysis/artifacts/r212_uart_txfifo_bind/r212_uart_txfifo_bind.json`
- 中英文环境变量文档：`qemu-fr/docs/device-env-vars.md`、`qemu-fr/docs/device-env-vars.en.md`
