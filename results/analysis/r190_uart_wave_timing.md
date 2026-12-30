# Round 190 — FR80 UART1 自主逐位 TX 虚拟时钟定时引擎（§4 开放边界）

## 1. 选点与 KNOWN_ISSUES 对应

- **轮次**：Round 190（累计 190）。
- **针对条目**：`KNOWN_ISSUES.md` §一 P2 `§4` 外设时序与硬件细节近似模型中的开放项
  「脱离虚拟时钟的自主逐位电压/边沿定时引擎与真机停止位级时序仍未建模、TX FIFO
  未与真实移位寄存器电压/边沿绑定」。
- **本轮范围**：在不改变既有串口字节流、IRQ 仲裁与客户机 RAM 的前提下，新增默认关
  `D300_A_UART_WAVE_TIMING=1` 模型，把 Round 84 的逐位 NRZ 逻辑波形按 BGR 波特率
  展开为连续电平段，并由独立 `QEMUTimer(QEMU_CLOCK_VIRTUAL)` 在段边界推进，输出
  `PLAN/SEG/END` 定时诊断供确定性核对。真机电压幅值与 Φ 实测仍属 §4 边界，条目
  保持 `[OPEN]` 并追加本轮进展。

## 2. 一手规格依据

依据 `docs/d300-open-source-references.md` §1 第一梯队 Cypress/Infineon
MB91610 Series FR80 Hardware Manual（CM71-10148 / Spec. # 002-04478 Rev.*A）：

- Ch.24 §24.5.3 Fig.24-16/24-17：空闲 mark → 起始位 space → 数据位（LSB first，
  仅 mode 2 + `BDS=1` 为 MSB first）→ 可选校验位 → `1+SBL+2*ESBL`（1..4）停止位；
- Ch.24 §24.4.2 Table 24-6（`SMR:MD/BDS`）、§24.4.4 Table 24-8
  （`ESCR:INV/L/PEN/P/ESBL`）、§24.6 Fig.24-21（NRZ / inverted NRZ）；
- Ch.24 §24.4.8 BGR 波特率分频 `bps = Φ / (BGR + 1)`（Round 68 已落地，
  Φ 为显式模型参数 `D300_A_UART_CLK_HZ`，默认 16 MHz）。

由 `bps` 得到单比特周期 `bit_ns = round(1e9 / bps)`；一帧 7..15 位，帧长
`frame_ns = bits * bit_ns`。把相邻同位连续位合并为电平段后，每段记录相对帧起点
`offset_ns`、`duration_ns` 与 `level`，停止位持续时长显式体现在末段（如 8E2 为
2 位 = 2000 ns，8N1 0xFF 的 9 个连续高电平合并为 28125 ns）。

## 3. 代码改动（默认关、零回归）

- **新增** `qemu-fr/hw/fr/d300_uart_wavetiming.h/.c`：
  - `d300_uart_wavetiming_bit_ns(bps)`：四舍五入位周期，`bps==0` 返回 0；
  - `d300_uart_wavetiming_build(smr, escr, data, bit_ns, out)`：复用 Round 84
    `d300_uart_wave_len/bit`，合并连续电平段；非法入参返回 0；
  - `d300_uart_wavetiming_edges(plan)`：段间跳变数 `nruns-1`；
  - `d300_uart_wavetiming_selftest()`：真实纯函数重放 8 条定时/停止位样例
    （`FR-UART-WAVETIMING-TEST ... PASS|FAIL`）。
- **修改** `qemu-fr/hw/fr/nikon_d300.c`：
  - `D300AUart` 增加默认关 `wave_timing`、`wt_timer`、`wt` 规划与活动态字段；
  - `d300_a_uart_add` 仅当 `D300_A_UART_WAVE_TIMING=1` 且 `reg_size>=16`（UART1）
    时创建独立 `QEMUTimer`，默认关不创建定时器；
  - UART1 TDR 写路径在既有 `WAVE-STATE` 诊断之后调用
    `d300_a_uart_wavetiming_start()`，要求 `D300_A_UART_BGR_TIMING=1` 且
    `bps>0`，否则输出 `WAVE-TIMING SKIP`；
  - 定时器回调按段边界推进，输出 `SEG idx=.. off=.. dur=.. due=.. now=.. lvl=..`，
    末段结束输出 `END idx=.. off=frame_ns due=.. now=..`；新 TDR 写若上一帧尚未
    结束则丢弃旧定时并按新字节重规划（不实现 TX FIFO 排队）；
  - 复位路径调用 `d300_a_uart_wavetiming_cancel()` 取消失活定时器；
  - `d300_a_init` 增加 `D300_A_UART_WAVE_TIMING=1` +
    `D300_A_UART_WAVE_TIMING_SELFTEST=1` 一次性自检。
- **修改** `qemu-fr/hw/fr/meson.build`：纳入 `d300_uart_wavetiming.c`。
- **文档**：`qemu-fr/docs/device-env-vars.md` 与 `.en.md` 同步登记
  `D300_A_UART_WAVE_TIMING` / `D300_A_UART_WAVE_TIMING_SELFTEST` 语义、依赖与边界。

默认路径（`wave_timing==0`）不分配定时器、不执行新函数、不输出新日志，既有
`D300_A_UART_*` 行为逐字节不变。

## 4. 确定性探针与结果

探针：`qemu-fr/tools/probe_r190_uart_wave_timing.py`，结果 **27 PASS / 0 FAIL**；
artifact：`results/analysis/artifacts/r190_uart_wave_timing/r190_uart_wave_timing.json`。

- **静态（13 项）**：C/H 一手锚点与纯函数声明、A-CPU 接线与 meson、中英 env
  文档同步；独立 Python 规格重放 `bit_ns` 边界（0/320k/1M/3M/7bps）、BGR 分频
  （16 MHz→1 MHz / 8 MHz→500 kHz / BGR=49→320 kHz）与 8 条定时样例 0 失配；
  反事实核验 `ESCR:INV` 翻转电平、8E2 停止位持续 2000 ns、`ESC:L=101` 空帧与
  `bit_ns<=0` 返回空段。
- **动态自检**：真实 `d300-a` QEMU 重放 8 条 `FR-UART-WAVETIMING-TEST` 全 PASS，
  字段与独立规格一致。
- **16 MHz 自然 UART1 TDR 写**：真实客户机自然触发 2 条 PLAN 且 2 帧全部由定时器
  到达 END（数据观测 `0x00` / `0x05`，非单一）；逐段 `off/dur/lvl` 与独立规格
  0 失配，`due == start + off`、`now >= due`，末停止位 `END` 的 `off/frame_ns`
  对齐；`bgr=0x000f`、`bps=1000000`、`bit_ns=1000`。
- **8 MHz 反事实**：`D300_A_UART_CLK_HZ=8000000` 下 34 条 PLAN / 14 帧 END 全部
  0 失配，`bps=500000`、`bit_ns=2000`；与 16 MHz 相比位周期和帧长均 2×。
- **默认关对照**：同刺激下 `WAVE-STATE=9` 证明自然 TDR 写发生，但
  `WAVE-TIMING PLAN/SEG/END` 全 0（默认路径零改动反事实）。

观测到的 `now` 相对 `due` 存在主机主循环调度延迟（如 1 Mbps 帧长 10 µs 时，
首段后后续段在 `now > due` 时刻记录），这正是本轮把定时到期时刻 `due` 与实际
回调时刻 `now` 分开记录的原因；模型不伪造立即完成，也不更改客户机时序。

## 5. 快速回归与边界

- `bash qemu-fr/tools/wsl_build.sh`（`-Werror`）PASS；
- `d300_ab_bridge.py --spi-selftest` 30/30 PASS，`--spi-duplex` PASS；
- `probe_acpu_uarts.py` 7/7 PASS，既有 `probe_r84_uart_wave.py` 21 PASS / 0 FAIL；
- `audit_assertions.py qemu-fr/tools`：354 个探针文件 0 恒真断言、76 条既有 WARN；
- `audit_boundaries.py`：`env_total=651` / `device_vars=279` /
  `undocumented_device=32`（新 env 已登记）；
- 未运行全量 `gate_all.sh`。

**仍开放**：真机串口引脚电压波形/停止位电气时序与 Φ 实测、TX FIFO 逐字节与
移位寄存器电压/边沿绑定、接收侧自主逐位采样定时；`KNOWN_ISSUES.md` §4 条目保持
`[OPEN]`，本轮仅把发送侧虚拟时钟逐位定时从「未建模」推进为默认关可复现模型。