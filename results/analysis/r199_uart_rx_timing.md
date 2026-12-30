# Round 199（P2 §4）：FR80 UART1 自主逐位 RX 虚拟时钟采样定时引擎

## 1. 目标与依据

针对 `KNOWN_ISSUES.md` §一 P2 §4「串口/外设时序」遗留：**接收侧自主逐位采样定时未建模**。Round 85 已落地逐位逻辑电平采样与 PE/FRE 误码纯函数，Round 190 已落地发送侧 TX 虚拟时钟定时引擎，但 RX 字节路径此前只在字节到达时立即采样，没有把「每位中点采样点」绑定到虚拟时钟定时器。

一手依据（`docs/d300-open-source-references.md` §1 第一梯队 Cypress/Infineon MB91610 Series FR80 Hardware Manual，CM71-10148 / 002-04478 Rev.*A）：

- Ch.24 §24.5.1 Fig.24-13：逐位接收时序（空闲 mark → 起始 space → 数据位 → 可选校验位 → 1..4 停止位 mark）；
- Ch.24 §24.4.2 Table 24-6：SMR:MD/BDS 位序；
- Ch.24 §24.4.4 Table 24-8：ESCR:INV/L2L1L0/PEN/P/ESBL 帧格式与极性；
- Ch.24 §24.4.3 Table 24-7：SSR:PE(0x20)/FRE(0x10) 误码位；
- Ch.24 §24.4.8 BGR 分频 `b = Φ / (v + 1)`（Round 68 已落地）。

## 2. 实现（默认关，零回归）

新增默认关开关 `D300_A_UART_RX_TIMING=1`（主开关，仅 A-CPU UART1 `0x80` 且 `reg_size>=16` 有效，需 `D300_A_UART_BGR_TIMING=1` 提供 BGR 波特率）与设备级自检 `D300_A_UART_RX_TIMING_SELFTEST=1`；同步登记 `qemu-fr/docs/device-env-vars.md(.en.md)`。

- 新增 `qemu-fr/hw/fr/d300_uart_rxtiming.c/.h`：
  - `d300_uart_rxtiming_bit_ns(bps)=round(1e9/bps)`；
  - `d300_uart_rxtiming_sample_ns(pos,bit_ns)=floor((2*pos+1)*bit_ns/2)`，非法入参返回 -1；
  - `d300_uart_rxtiming_build(smr,escr,data,bit_ns,&plan)` 复用 Round 84 逐位波形生成 `bits[]` 与每位中点采样偏移 `sample_ns[]`，记录 `nbits/frame_ns/last_sample_ns`；
  - `d300_uart_rxtiming_eval(smr,escr,samples,&data,&err)` 复用 Round 85 口径计算解码数据与 PE/FRE 误码；
  - `d300_uart_rxtiming_selftest()` 输出 10 条 `FR-UART-RXTIMING-TEST ... PASS|FAIL`（8 条干净帧 + 2 条 PE/FRE 反事实）。
- `qemu-fr/hw/fr/nikon_d300.c`：
  - `D300AUart` 新增 `rx_timing`、`rt_timer`、`rt`、`rt_idx`、`rt_start_ns`、`rt_active`；
  - `d300_a_uart_add()` 仅当 `D300_A_UART_RX_TIMING=1` 且 `reg_size>=16` 分配独立 `QEMUTimer(QEMU_CLOCK_VIRTUAL)`；
  - UART1 RX 字节路径在既有 `rx 0x..` 日志后调用 `d300_a_uart_rxtiming_start(u,b)`：读取当前 `SMR/ESCR` 与 BGR 波特率，规划后输出 `RX-TIMING PLAN data=.. smr=.. escr=.. bgr=.. clk=.. bps=.. bit_ns=.. bits=.. frame_ns=.. sample0=.. last=.. start=..`；
  - 回调在每个采样点输出 `RX-TIMING SAMPLE idx=.. off=.. due=.. now=.. lvl=..`，最后一个采样点后调度至帧末 `frame_ns`，输出 `RX-TIMING END idx=.. off=.. due=.. now=.. data=0x.. err=0x..`；
  - 若上一帧采样定时尚未结束又收到新字节，输出 `RX-TIMING ABORT` 并重规划（未实现 RX FIFO 排队）；`bps==0` 或帧格式非法输出 `RX-TIMING SKIP`；
  - 复位调用 `d300_a_uart_rxtiming_cancel(u)`；`d300_a_init` 增加 `_SELFTEST=1` 自检入口；`meson.build` 纳入新 C 文件。
- 默认关闭时不分配定时器、不执行新函数、无新日志，UART 字节流/IRQ/客户机 RAM 零改动。

## 3. 确定性探针与结果

`qemu-fr/tools/probe_r199_uart_rx_timing.py`：**23 PASS / 0 FAIL**（静态 11 + 动态 12；artifact 23 PASS / 0 FAIL）。

静态核验：

- C/H 锚点、默认关接线、`meson.build`、中英 env 文档同步齐全；
- 独立 Python 规格重放 `bit_ns` 7 条边界（1M→1000、500k→2000、320k→3125、7bps→142857143、3M→333、0→0、1bps→1000000000）0 失配；
- 采样点中点网格奇数 `bit_ns` 取整（3125：`sample0=1562`、`last=29687`）与非法入参（pos<0/pos>=16/bit_ns<=0 返回 -1）非恒真；
- BGR 分频 16 MHz/(15+1)=1 Mbps、8 MHz/(15+1)=500 kbps；
- 10 条 RX 采样定时/误码样例 0 失配；PE/FRE 与干净帧正交（反事实）。

动态核验（真实 `qemu-system-fr -M d300-a`，经 UART1 AF_UNIX 逐字节间隔注入 `0x55,0xAA,0x0F,0xF0`）：

1. **自检组**：10 条 `FR-UART-RXTIMING-TEST` 全 PASS，tag/参数/期望值与样例表逐项一致；
2. **16 MHz 运行**：4 字节均产生完整帧，`bgr=0x000f`、`clk=16000000`、`bps=1000000`、`bit_ns=1000`、10 位帧 `frame_ns=10000`、`sample0=500`、`last=9500`；每帧 10 个 SAMPLE，逐点核对 `idx/off/due/now>=due/lvl` 与独立规格 0 失配；END 全部 `data==decoded==注入字节`、`err=0`；无 ABORT/SKIP；
3. **8 MHz 反事实**：`clk=8000000`、`bps=500000`、`bit_ns=2000`、`sample0=1000`、`last=19000`、`frame_ns=20000`，为 16 MHz 的 2 倍，逐采样点/解码仍 0 失配；
4. **默认关反事实**：同刺激收到 4 条 `rx 0x..` 日志但 0 条 `RX-TIMING` 行（默认路径零改动）。

观测到虚拟时钟定时器存在主循环调度延迟（`now` 相对 `due` 晚数微秒到数十微秒），模型把 `due`/`now` 分开记录，不伪造精确即时完成。

## 4. 仍开放边界

本条仅覆盖 UART1 接收侧在 BGR 波特率已知时的虚拟时钟逐位中点采样网格与帧末误码计算，仍不等于真机硅级接收器：

- RX 线路尚未建模为连续异步电平输入与起始边沿检测（当前以接收字节生成线路波形后按采样点推进）；
- 噪声/毛刺、采样时钟容差（bps 偏差累计漂移到中点之外）及混合 Rx 中断时序未建模；
- TX FIFO / RX FIFO 逐字节多项排队与溢出重传的定时绑定未建模（目前新字节到达会 ABORT 旧帧）；
- 真机 Φ 未测定、未做硅级电气/时序测定。

`KNOWN_ISSUES.md` §一 P2 §4 条目保持 `[OPEN]`，并追加本轮进展。
