# Round 84 — FR80 MB91610 UART 逐位 TX NRZ 波形引擎（起始/停止/反相/位序）

> 日期：2026-12-28　|　基线：Round 83（`4c293c4`）→ Round 84
> 单智能体串行、默认关、零回归；不改任何受跟踪运行产物 JSON。

## 1. 缺口与一手规格

[`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队已纳入 Cypress/Infineon **MB91610 Series FR80 Hardware Manual**（CM71-10148 / Spec. # 002-04478 Rev.*A）。Round 78 落地 SSR 发送侧 TDRE/TBI 状态机、Round 79 落地 ESCR/SMR 帧格式解码（数据位宽 5–9、停止位 1–4、偶/奇校验、7–15 位帧长）、Round 81 落地 SMR 工作模式/时钟/位序解码，但三轮 §4 均明确留空「**自主逐位 TX 波形引擎与停止位级时序**」「**ESCR:INV 反相 NRZ 与 BDS MSB/LSB first 未落到逐位波形引擎**」。本轮核对一手规格并闭环该边界：

- **Ch.24 §24.5.3 Fig.24-16/24-17（Serial Transmission）**：NRZ 逐位发送时序为「空闲 mark=1 → 起始位 space=0 → 数据位（LSB 或 MSB first）→ 校验位（可选）→ 停止位 mark=1（1..4 位）」；停止位与空闲同为 mark 电平。
- **§24.4.2 Table 24-6（SMR）**：`MD2MD1MD0` 定义 mode 0/1 异步与 mode 2 时钟同步；`BDS`（bit2）**仅 mode 2 时钟同步下** 1=MSB first、异步 mode 0/1 固定 LSB first；`SBL`（bit4）参与停止位长度选择。
- **§24.4.4 Table 24-8（ESCR）**：`L2L1L0` 数据位宽 8/5/6/7/9；`ESBL`（bit6）扩展停止位；`INV`（bit5）**反相 NRZ**；`PEN`（bit4）校验使能（仅 mode 0）、`P`（bit3）偶/奇校验。停止位数 = `1 + SBL + 2*ESBL`（1..4 位）。
- **§24.6 Fig.24-21（Data signaling）**：`INV=1` 时整条 NRZ 波形极性翻转（空闲/停止 mark→0、起始 space→1、数据与校验位逐位取反）。

**固件实测对齐**：客户机自然启动 UART1 写 `SMR(+3)=0x4F`（`MD=010` mode 2 时钟同步、`SBL=1`、`BDS=1` → MSB first）、`ESCR(+1)=0x00`（`INV=0`、8 数据位、`PEN=0`、1 停止位），推得 10 位帧（1 起始 + 8 数据 + 1 停止），与 Round 79 `frame_ns=10000` 一致；自然 TDR 写入数据取 `[0x00,0x03,0x05]`，逐位波形串 3 种非恒真。`ESCR:INV=1` 与 mode 0/1 异步、奇偶校验、5/6/7/9 位数据、2/3/4 停止位等组合在自然启动中未出现，由 8 条手册波形样例经真实纯函数确定性覆盖。

## 2. 落地内容（默认关）

- 新增 `qemu-fr/hw/fr/d300_uart_wave.c/.h` 与 `hw/fr/meson.build` 条目，9 个纯函数（复用 Round 79 `d300_uart_fmt.h` 帧格式与 Round 81 `d300_uart_smr.h` 位序口径）：
  - `d300_uart_wave_inv` / `_idle` / `_start` / `_stop`：INV 极性与 mark/space 电平；
  - `d300_uart_wave_msb_first`：异步固定 LSB first，仅同步 mode 2 且 `BDS=1` 为 MSB first；
  - `d300_uart_wave_data_bit`：第 idx 个数据位按 LSB/MSB first 抽取后按 INV 取反；
  - `d300_uart_wave_parity`：偶/奇校验位（PEN 不使能时返回空闲电平）、按 INV 取反；
  - `d300_uart_wave_len` / `_bit` / `_render`：一帧位数与第 pos 位逐位逻辑电平、空格分隔 0/1 波形串。
- `hw/fr/nikon_d300.c`：`D300AUart` 增 `wave`（默认 0），由 `D300_A_UART_WAVE=1` 置位；仅 UART1（`reg_size>=16`）在 TDR 写路径按当前 `SMR`/`ESCR`/写入字节调用 `d300_a_uart_wave_diag` 输出 `WAVE-STATE` 诊断行；`D300_A_UART_WAVE_SELFTEST=1` 在 `d300_a_init` 一次性重放 8 条手册逐位波形样例。无新定时器、无伪造 IRQ；默认 `wave==0` 逐字节沿用原路径、零改动。
- 同步 `qemu-fr/docs/device-env-vars.md(.en.md)` 三旋钮 `D300_A_UART_WAVE` / `_LOG` / `_SELFTEST`。
- `audit_boundaries.py`：本轮 3 旋钮全部已文档化，未增 `undocumented_device`。

## 3. 验证结果

确定性探针 `qemu-fr/tools/probe_r84_uart_wave.py` **21 PASS / 0 FAIL**（artifact `results/analysis/artifacts/r84_uart_wave/r84_uart_wave.json`）：

- **静态 10**：C/H 锚点、接线与 meson、中英 env 文档同步、独立 Python 规格重放 8 条手册波形样例 0 失配、INV 极性翻转、异步固定 LSB first / 仅 mode2+BDS MSB first、偶/奇校验与 PEN 门控、停止位 1..4 与帧长 7..15、数据位宽 8/5/6/7/9 与禁用码正反事实非恒真。
- **动态 11**（真实 `d300-a` QEMU）：
  1. `D300_A_UART_WAVE=1 + _SELFTEST=1`：8 条 `FR-UART-WAVE-TEST` 经真实纯函数全部 PASS，tag/smr/escr/data/len/expect 逐条一致；
  2. `D300_A_UART_WAVE=1 + _LOG=1`：客户机自然写 UART1 TDR 产生 50 条 `WAVE-STATE` 行，逐行按独立 Python 逐位波形纯函数重放 0 失配；`data_dist=[0x00,0x03,0x05]`、波形串 3 种非恒真；自然 `smr=0x4F`/`escr=0x00`、`len=10`、`inv=0`、`msb=1`（如实记为无自然 INV=1 / 异步事件源边界）；
  3. 默认关 + `_LOG=1` + 同刺激：0 条 `WAVE-STATE`（默认路径零改动反事实）。

**快速验证全绿**：`wsl_build.sh -Werror` 编译全绿；`--spi-selftest` 20/20、`--spi-duplex` 默认 PASS、`probe_acpu_uarts.py` 7/7、`probe_r71_uart_fbyte_trig.py` 13/13、`probe_r72_bsm.py` 16/16、`probe_r73_icr.py` 22/22、`probe_r74_dim.py` 23/23、`probe_r75_icu_levels.py` 21/21、`probe_r76_tbr_vectors.py` 25/25、`probe_r77_uart_ssr_ore.py` 22/22、`probe_r78_uart_tx_tdre_tbi.py` 20/20、`probe_r79_uart_frame_fmt.py` 21/21、`probe_r80_uart_fcr_ctrl.py` 21/21、`probe_r81_uart_smr_mode.py` 19/19、`probe_r82_uart_frii_idle.py` 21/21、`probe_r83_uart_rtx.py` 23/23；`audit_assertions.py` 255 探针 0 FAIL / 75 既有 WARN（新探针 0 WARN）；`audit_boundaries.py` 新 3 旋钮全部已文档化；文档相对链接检查本轮 0 broken。按约定未跑全量 `gate_all.sh`（84 < 123）。

## 4. 仍开放

- 客户机自然启动 `SMR=0x4F`/`ESCR=0x00` 下 `INV=0`、`PEN=0`、mode 2 同步固定，反相 NRZ、异步 mode 0/1、奇偶校验、5/6/7/9 位数据与 2/3/4 停止位无自然事件源，仍为纯函数/诊断层验证；本引擎输出逐位 0/1 逻辑电平序列而非硅级电压/边沿定时波形，Φ 真机未测定、未做硅级测定。
- 时序 P2 其他边界（脱离客户机 CLK 的自主逐位波形定时引擎、停止位级时序真机测定、双 FIFO 独立物理缓冲、TOPPERS/ASP µITRON 事件标志语义核对）仍开放。

## 5. 复现

`QEMU=<qemu-system-fr> python3 qemu-fr/tools/probe_r84_uart_wave.py`
