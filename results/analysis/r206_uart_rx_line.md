# Round 206：FR80 UART1 连续异步 RX 线路 / 起始边沿 / 毛刺与时钟容差模型

- **轮次**：Round 206（累计 206；本轮接续 R85 纯函数逐位 RX 波形、R190 TX 定时引擎与 R199 RX 逐位采样定时引擎；仓库内并发的 R204 为 `[0x44C90].bit1` 直接窗口假阴性勘误，属另一轮次）
- **针对条目**：`KNOWN_ISSUES.md` §一 P2 §4「串口 / SER50 / UART」中 `仍开放` 的「RX 连续异步线路/起始边沿检测与噪声/时钟容差」（条目保持 `[OPEN]`，边界收窄）
- **一手依据**：`docs/d300-open-source-references.md` §1 第一梯队 Cypress/Infineon MB91610 Series FR80 Hardware Manual（CM71-10148 / 002-04478 Rev.\*A）Ch.24 §24.5.1 Fig.24-13（接收时序、起始位边沿与位中点采样）、§24.4.2 Table 24-6（SMR/ESCR 帧格式）、§24.4.4 Table 24-8（帧长/数据位/停止位）、§24.4.3 Table 24-7（误码位）、§24.4.8 BGR（`b=Φ/(v+1)`）；帧格式/解码/误码口径复用 Round 85，位时间口径复用 Round 190/199。

## 选点与目标

R199 已将 UART1 RX 从瞬时字节推进到虚拟时钟逐位中点采样，但线路本身仍是「单帧、固定一位空闲、理想时钟、无起始边沿判别」的构造，未覆盖真实异步串口接收端必须面对的连续线状态：背靠背帧、空闲中的窄毛刺、空闲→起始边沿筛选、反相极性（`ESCR:INV`）的空闲/起始电平、接收端时钟偏差造成的采样漂移、以及起始位中点仍非起始电平的伪起始拒绝。本轮以默认关诊断模型补齐这些纯函数与设备级可复现核验，不接管 UART1 数据路径/IRQ，也不新增定时器。

## 代码改动（默认关，零回归）

- 新增 `qemu-fr/hw/fr/d300_uart_rxline.h` / `.c`：
  - `D300UartRxLine` 以最多 64 个连续电平段 `seg[offset_ns, duration_ns, level]` 表达连续线路，相邻同电平自动合并；记录 `smr/escr/idle_level/start_level/bit_ns/total_ns/nsegs`。
  - 纯函数：`d300_uart_rxline_init`、`_add_seg`、`_append`（追加空闲段 + `d300_uart_wavetiming_build` 单帧段）、`_build`、`_level_at`（越界按空闲电平延续）、`_rx_bit_ns(bit_ns, ppm)`（`bit_ns + bit_ns*ppm/1e6`，C 向零取整，非正钳位 0）、`_detect_start(line, from_ns, min_active_ns, &edge)`（只接受 `offset>=from_ns`、前段为空闲、当前为起始电平、持续时长 `>= min_active_ns` 的边沿）、`_receive(...)`（起始检测 → 按 `rx_bit_ns` 逐位中点采样 → 起始位中点非起始电平则置 `start_rejected` 返回 0 → 否则调用 R199 `d300_uart_rxtiming_eval` 解码并给出 PE/FRE 误码）、`_selftest()`。
  - 自检 13 条：8 条干净帧 + 双帧连续 + 毛刺过滤 + 3 条反事实（未过滤毛刺伪起始、±20% 时钟偏差），逐条输出 `FR-UART-RXLINE-TEST: ... PASS|FAIL`。
- `qemu-fr/hw/fr/nikon_d300.c`：A-CPU UART1 增加默认关 `D300_A_UART_RX_LINE=1`（仅 `reg_size>=16` 且已有 `D300_A_UART_BGR_TIMING=1` 时启用），附加诊断旋钮 `D300_A_UART_RX_LINE_CLK_PPM=<ppm>`（默认 0，钳位 ±500000）与 `_SELFTEST=1` 入口。UART1 RX 字节路径在 R199 `d300_a_uart_rxtiming_start()` 之后调用诊断函数，输出 `RX-LINE PLAN/SAMPLE/FRAME`（含累计时间轴 `start/edge/total`、逐采样点 `pos/off/lvl`、`rx_bit_ns`、解码 `data` 与 `err`），拒绝时输出 `RX-LINE REJECT`，缺 BGR 时输出 `RX-LINE SKIP`；`rx_line==0` 时默认路径逐字节零改动。复位清零诊断累计时钟/计数。
- `qemu-fr/hw/fr/meson.build` 纳入新 C 文件；`qemu-fr/docs/device-env-vars.md` 与 `.en.md` 同步登记 3 个环境变量及上述边界。

## 验证结果

- `bash qemu-fr/tools/wsl_build.sh`（-Werror）通过。
- 探针 `qemu-fr/tools/probe_r206_uart_rx_line.py`：**29 PASS / 0 FAIL**，工件 `results/analysis/artifacts/r206_uart_rx_line/r206_uart_rx_line.json`。
  - 静态 13 项：头/源 API 与一手手册锚点、`nikon_d300.c` 接线、`meson.build`、中英 env 文档同步、独立 Python 规格重放 13 条样例 0 失配、13 条组成（10 理想解码 + 2 时钟失配 + 1 毛刺拒绝）、反相极性、毛刺最小脉宽边界（300 ns 接受 / 301 ns 跳过至真实帧 3000 ns）、`rx_bit_ns` 边界（0→1000、±200k→1200/800、非法→0）、±5% 仍解 0x55 与 ±20% 失配的反事实分离。
  - 动态 16 项（真实 `qemu-system-fr -M d300-a`）：`_SELFTEST=1` 13/13 PASS；16 MHz 注入 `0x55/0xAA/0x0F/0xF0` 产生 4 帧，`BGR=0x000f`、`clk=16 MHz`、`bps=1,000,000`、`bit_ns=idle_ns=1000`、`total_ns=11000`、`min_active=500`，逐采样点/解码/误码 0 失配且 0 条 `SKIP`；8 MHz 反事实 `bps=500,000`、`bit_ns/idle_ns/total=2000/2000/22000` 全为 2×；`CLK_PPM=200000` 反事实 `rx_bit_ns=1200` 逐采样点匹配独立规格，固件自然 SMR `0x4f`（MSB-first）下首帧 `0x55→0x2B`（≠注入值，非恒真）；默认关组同刺激 0 条 `RX-LINE` 行而仍收到 4 条 `rx 0x..` 日志。
- 快速回归：`--spi-selftest` 30/30 PASS、`--spi-duplex` PASS、`probe_acpu_uarts.py` 7/7 PASS、`probe_r199_uart_rx_timing.py` 23 PASS、`probe_r190_uart_wave_timing.py` 27 PASS、`probe_r85_uart_rxwave.py` 20 PASS；`audit_assertions.py qemu-fr/tools` PASS（369 个探针文件 0 FAIL / 76 WARN）、`audit_boundaries.py` 通过、`audit_docs.py` 0 断链 / 0 超限 / 0 重复标题。未跑全量 `gate_all.sh`。

### 13 条自检向量摘要（真实纯函数与独立 Python 规格一致）

| 样例 | 配置 | 期望 |
|---|---|---|
| 8n1 0x55 1 Mbps | SMR=0x00 ESCR=0x00 bit=1000 ns | 边沿 1000，解 0x55，err 0 |
| 8n1 0xff 312.5 kbps | bit=3125 ns | 边沿 3125，解 0xff，err 0 |
| 8e2 0xff | SMR:SBL + ESCR:ESBL | 12 位帧，解 0xff |
| 8n1 反相 0x55 | ESCR:INV，bit=500 ns | 空闲 0/起始 1，边沿 500，解 0x55 |
| 7o1 0x55 | ESCR:LM=6 位+奇校验 | 10 位帧，解 0x55 |
| mode2 9-bit MSB 2 stop | SMR=0x54 ESCR=0x04 | 12 位帧，解 0x1ff |
| 5n1 0x1a | ESCR:LM=5 位 | 7 位帧，解 0x1a |
| 8o1 0x00 反相 | ESCR:INV+PEN，奇校验 | 11 位帧，解 0x00 |
| 双帧连续 | 0x55 后空闲 1000 ns 接 0xAA | 第一边沿 1000、第二边沿 12000，顺序解 0x55/0xAA |
| 毛刺过滤 | 空闲 1000 + 300 ns 毛刺 + 空闲 1700 + 帧；`min_active=500` | 跳过毛刺，边沿 3000，解 0x55 |
| 反事实：未过滤毛刺 | 同线路但 `min_active=0` | 误锁边沿 1000，起始中点 1500 为空闲 → `start_rejected`，rc=0 |
| 反事实：+20% 时钟 | SMR=0x00，ppm=+200000，`rx_bit_ns=1200` | 0x55→0xEB，err 0 |
| 反事实：−20% 时钟 | SMR=0x00，ppm=−200000，`rx_bit_ns=800` | 0x55→0x29，err 0 |

## 结论与仍开放边界

- 结论：R199 的单帧采样定时模型之上，本轮补齐了连续线路段、空闲→起始边沿检测、最小脉宽毛刺过滤、伪起始中点拒绝、`ESCR:INV` 极性与接收端时钟偏差采样漂移的默认关纯函数/诊断层，为后续把 UART1 RX 自然字节流与真实起始边沿/噪声条件对齐提供可验证基线。
- 边界：仅为诊断级虚拟连续线路模型，**不接管 UART1 数据路径/IRQ、无新定时器、不改客户机 RAM/字节流、不驱动真实外部引脚**。真机 Φ 测定、硅级电压/停止位电气时序、TX FIFO 逐字节与移位寄存器电平绑定、FIFO 多字节排队溢出回传仍开放；§4 串口条目保持 `[OPEN]`，本轮仅收窄「RX 连续异步线路/起始边沿/噪声/时钟容差」边界。
