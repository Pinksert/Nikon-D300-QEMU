# Round 68 — 依据 Infineon FR60 手册把 A-CPU UART BGR 落地为分频时序模型

> 基线：`4a8b9ee`（工作区改名路径同步后）；本轮改 `nikon_d300.c`（默认关）、新增探针与文档，快速验证全绿，按约定未跑全量 `gate_all.sh`。
> 外部来源：[`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队「Infineon FR60 MB91470/480 硬件手册」Ch.8/Ch.15 与 §5「P2 外设时序近似 / UART BGR 仅记日志」速查行。

## 1. 依据与范围

对应 [`KNOWN_ISSUES.md`](../../KNOWN_ISSUES.md) §4 开放项「A-CPU UART BGR 分频仅记日志、未参与移位/完成时序」。

- **一手公式**（Fujitsu/Infineon FR60 MB91460/91470/480 User Manual，USART 章「Setting the Baud Rate」及 FR60 Hardware Manual Ch.14）：
  BGR(+4..+5) 为 16 位重载计数器，重载值 `v` 与精确波特率满足 `b = Φ / (v + 1)`（等价 `v = [Φ / b] - 1`）；`v = 0` 停止重载计数器；异步模式因内部过采样建议 `v ≥ 4`。
- **架构边界**：FR60（MB91470/480）与 D300 的 FR80 同指令族，但片内外设偏移需逐一核对，**不照搬 FR60 寄存器布局**；本轮只把手册的一手分频公式下沉为 A 段 UART 的模型层，寄存器地址仍沿用 D300 固件实测布局（`0x00060` / `0x00080` / `0x00090`）。Φ（外设机器时钟）在 D300 真机上未测定，作为显式模型旋钮 `D300_A_UART_CLK_HZ`（默认 `16000000`，与手册 16 MHz 示例一致）。

## 2. C 侧实现（`qemu-fr/hw/fr/nikon_d300.c`）

`D300AUart` 新增三字段：`int bgr_timing`、`uint64_t clk_hz`、`uint16_t bgr`，由 `d300_a_uart_add()` 解析环境变量初始化：

- `D300_A_UART_BGR_TIMING=1`（默认 0）：启用 BGR 分频时序；`D300_A_UART_CLK_HZ=<n>`（默认 `16000000`）：设置 Φ。
- 纯函数 `d300_a_uart_bps(u) = clk_hz / (bgr + 1)`（未启用或 `bgr==0` 返回 0）；`d300_a_uart_frame_ns(u) = round(10e9 / bps)`，即 10 位异步帧（1 start + 8 data + 1 stop）时长（ns）。
- `d300_a_uart_write()` 捕获 BGR(+4..+5) 写入，更新 `u->bgr`；启用时打印 `BGR-TIMING v=.. clk=.. bps=.. frame_ns=.. (FR60 b=Phi/(v+1))`。
- RX/TX 定时器：`rx_delay`（原固定 `10000ns`）与 TX ACK 延时（原固定 `2000000ns`）在 `frame_ns > 0` 时改用 `frame_ns`，否则回退固定值。
- `d300_a_uart_reset()` 清 `u->bgr = 0`，保留 `bgr_timing` / `clk_hz` 配置。

**零回归保证**：`bgr_timing=0`（默认）时 `frame_ns==0`，所有定时器时长与原固定值逐字节一致，BGR 仍只打原有 `BGR = 0x%04x` 日志。

## 3. 固件实测 BGR 与分频结果

真实 `d300-a`（`A3000111.bin`）三组 UART 固件实写 BGR 全部被纳入模型：

| UART | 基址 | 固件 BGR | Φ=16MHz → bps / frame_ns | Φ=24MHz → bps / frame_ns |
|---|---|---|---|---|
| UART0 (GPS) | `0x00060` | `0x1457` (5207) | 3072 / 3255208 | 4608 / 2170139 |
| UART1 (EEPROM) | `0x00080` | `0x000f` (15) | 1000000 / 10000 | 1500000 / 6667 |
| UART3 (IPC) | `0x00090` | `0x0031` (49) | 320000 / 31250 | 480000 / 20833 |

`probe_r68_uart_bgr_timing.py` 逐条以纯函数 `b == Φ // (v+1)` 与 `frame_ns == round(10e9 / b)` 核验全部 BGR-TIMING 行，并验证 Φ 旋钮从 16MHz→24MHz 时同一 BGR 的波特率/帧时长按公式缩放；默认关组 0 条 BGR-TIMING 且原 `BGR = 0x0031 (49)` 日志完好。

## 4. 验证结果

- `probe_r68_uart_bgr_timing.py`：**10 PASS / 0 FAIL**（静态 4：11 处 C 锚点、环境变量文档、外部手册来源、既有 BGR 回归锚点；动态 6：公式逐行纯函数核验、UART3 16MHz/24MHz 精确值、默认关零改动、三组 UART BGR 全覆盖），artifact [`r68_uart_bgr_timing.json`](artifacts/r68_uart_bgr_timing/r68_uart_bgr_timing.json)。
- `ninja -C ~/qemu/build-fr qemu-system-fr`（`-Werror`）：1227/1227 全绿，零告警。
- 快速回归全绿：`--spi-selftest` 20/20、`--spi-duplex` 默认 PASS、`probe_acpu_uarts.py` 7/7、`wsl_smoke.sh` 固件装载正常、`py_compile` OK。
- 审计：`audit_assertions.py` **237 探针 0 FAIL / 75 既有 WARN**（新探针无新增 WARN）、`audit_boundaries.py` `device_vars=184`（+2 为新增两旋钮，已入文档）/ `undocumented_device=31` 不变、文档相对链接 0 broken。

## 5. 仍开放边界

- Φ 真机频率未测定，`D300_A_UART_CLK_HZ` 仍是显式模型旋钮；FR60 分频公式与 D300 FR80 UART 硬件一致性未做硅级验证。
- 尚未实现脱离客户机 CLK 的自主逐位波形引擎与停止位建模；位/帧时长目前驱动 RX/TX 定时器完成时序，非真实移位寄存器逐位采样。
- 复现：`QEMU=~/qemu/build-fr/qemu-system-fr python3 qemu-fr/tools/probe_r68_uart_bgr_timing.py`。
