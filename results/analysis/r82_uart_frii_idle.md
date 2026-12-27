# Round 82 — FR80 MB91610 UART FCR1:FRIIE 8 时钟接收空闲检测模型

> 日期：2026-12-28　|　基线：Round 81（`95f2905`）→ Round 82
> 单智能体串行、默认关、零回归；不改任何受跟踪运行产物 JSON。

## 1. 缺口与一手规格

[`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队已纳入 Cypress/Infineon **MB91610 Series FR80 Hardware Manual**（CM71-10148 / Spec. # 002-04478 Rev.*A）。Round 71 落地 FCR1.FSEL / FCR0.FE / FBYTE 相等匹配触发，Round 80 落地 FCR0/FCR1 FIFO 清零与使能控制，但两轮 §4/§5 均明确留空「`FCR1:FRIIE` 8 时钟接收空闲触发未建模」。本轮核对一手规格并闭环该边界：

- **Ch.24 §24.4.7 FCR1（+0x0e，字节视图 bit4..0）**：`FRIIE`(bit3, `0x08`) 为接收 FIFO 空闲检测使能位。
- **§24.14.2 / §24.21.11「Occurrence of Interrupts when Reception FIFO is Used and Flag Set Timing」/ Table 24-47**：
  - 相等匹配：`RX FIFO` 内有效数据数 == `FBYTE_RX` 设定数时 `SSR:RDRF=1`（Round 71 口径）；
  - **FRIIE 空闲触发**：`FRIIE=1` 且 FIFO 内数据数未达设定数（`rx_cnt < target`）时，若接收空闲状态按波特率时钟持续 **8 个时钟或以上**，则 `SSR:RDRF=1`；
  - **8 时钟计数期间读 RDR**：计数器清 0 并重新开始计 8 时钟；
  - **RX FIFO 禁能**：计数器清 0；FIFO 仍含数据、重新使能后重启计数；
  - 接收中断条件 `SCR:RIE=1 && RDRF`（§24.5 Table 24-12）；`RDRF` 在读 RDR 至 FIFO 空时清除（Round 77 口径）。

**固件实测对齐**：客户机自然启动 UART1 写 `FCR1(+0x0e)=0x04`（`FSEL=0`、`FRIIE=0`）、`FCR0(+0x0f)=0x0c→0x0d→0x0f→0x00`、`FBYTE2(+0x0c)=0x0e`，`FRIIE` 位自然为 0，故空闲触发在自然启动中不置位；其门控语义由 29 条手册样例经真实纯函数确定性覆盖（含 `idle=7` 未触发 / `idle=8` 触发的 8 时钟边界与读 RDR / 禁能清 0 反事实）。

## 2. 落地内容（默认关）

- 新增 `qemu-fr/hw/fr/d300_uart_frii.c/.h` 与 `hw/fr/meson.build` 条目，7 个纯函数：
  - `d300_uart_frii_enabled(fcr1)`：`FCR1:FRIIE` 门控；
  - `d300_uart_frii_match_rdrf(cnt,target)`：相等匹配 `target>0 && cnt==target`（非 `>=`）；
  - `d300_uart_frii_idle_rdrf(fcr1,cnt,target,idle_clocks)`：`FRIIE=1 && cnt<target && idle_clocks>=8`；
  - `d300_uart_frii_rdrf(...)`：相等匹配 OR 空闲触发；
  - `d300_uart_frii_cnt_on_rdr(fcr1,idle_clocks)`：8 时钟计数期间读 RDR 清 0，计满 8 或 `FRIIE=0` 保持；
  - `d300_uart_frii_cnt_on_disable(fcr0,fcr1,idle_clocks)`：按 `FSEL` 判选中 RX FIFO 的 `FEx=0` 清 0；
  - `d300_uart_frii_rx_irq(...,rie)`：接收中断 `RIE && RDRF`。
- `hw/fr/nikon_d300.c`：`D300AUart` 增 `int frii` 与 `int64_t frii_last_ns`（默认 0），由 `D300_A_UART_FRIIE=1` 置位；UART1（`reg_size>=16`）在 FCR/FBYTE 写路径按 `now - frii_last_ns` 与 `d300_a_uart_bps()` 推导空闲波特率时钟数，读 RDR 命中 `cnt_on_rdr`、FCR0 写命中 `cnt_on_disable` 时把 `frii_last_ns` 归零重计；`D300_A_UART_FRIIE_LOG=1` 输出 `FRII-STATE` 诊断行；`D300_A_UART_FRIIE_SELFTEST=1` 在 `d300_a_init` 一次性重放 29 条手册样例。无新定时器、无伪造 IRQ；SCR:RIE 位偏移沿用固件实测未强行接管。默认 `frii==0` 逐字节沿用原路径、零改动。
- 同步 `qemu-fr/docs/device-env-vars.md(.en.md)` 三旋钮 `D300_A_UART_FRIIE` / `_LOG` / `_SELFTEST`。
- `audit_boundaries.py`：`device_vars=219`（较上轮 +3，本轮 3 旋钮全部已文档化）、`undocumented_device=35`（未增）。

## 3. 验证结果

确定性探针 `qemu-fr/tools/probe_r82_uart_frii_idle.py` **21 PASS / 0 FAIL**（artifact `results/analysis/artifacts/r82_uart_frii_idle/r82_uart_frii_idle.json`）：

- **静态 10**：C/H 锚点、接线与 meson、中英 env 文档同步、纯函数 29 条手册样例重放 0 失配、8 时钟边界（`idle=7` 未触发 / `idle=8` 触发）、FRIIE=0 与 `cnt>=target` 反事实、读 RDR 与禁能清 0 反事实、RIE 门控非恒真。
- **动态 11**（真实 `d300-a` QEMU）：
  1. `D300_A_UART_FRIIE=1 + _SELFTEST=1`：29 条 `FR-UART-FRII-TEST` 经真实纯函数全部 PASS，tag/fcr1/fcr0/cnt/target/idle/expect 逐条一致；
  2. `D300_A_UART_FRIIE=1 + _LOG=1`：客户机自然写 FCR/FBYTE 产生 114 条 `FRII-STATE` 行，逐行按纯函数重放 0 失配，`idle` 取值多值非恒真（0,2,3,4,5,7,9,11,18,22,…,255），`en` 取 0/1；自然 `FCR1=0x04` 令 `frii=0`/`idle_rdrf=0`，空闲触发由 29 条纯函数自检确定性覆盖；
  3. 默认关 + `_LOG=1` + 同刺激：0 条 `FRII-STATE`（默认路径零改动反事实）。

**快速验证全绿**：`wsl_build.sh -Werror` 编译全绿；`--spi-selftest` 20/20、`--spi-duplex` 默认 PASS、`probe_acpu_uarts.py` 7/7、`probe_r71_uart_fbyte_trig.py` 13/13、`probe_r72_bsm.py` 16/16、`probe_r73_icr.py` 22/22、`probe_r74_dim.py` 23/23、`probe_r75_icu_levels.py` 21/21、`probe_r76_tbr_vectors.py` 25/25、`probe_r77_uart_ssr_ore.py` 22/22、`probe_r78_uart_tx_tdre_tbi.py` 20/20、`probe_r79_uart_frame_fmt.py` 21/21、`probe_r80_uart_fcr_ctrl.py` 21/21、`probe_r81_uart_smr_mode.py` 19/19；`audit_assertions.py` 253 探针 0 FAIL / 75 既有 WARN（新探针 0 WARN）；`audit_boundaries.py` 新 3 旋钮全部已文档化；文档相对链接检查本轮 0 broken。按约定未跑全量 `gate_all.sh`（82 < 123）。

## 4. 仍开放

- 客户机自然启动未置 `FCR1:FRIIE=1`，故 8 时钟空闲触发无自然事件源，仍为纯函数/诊断层验证；读 RDR 与禁能清 0 依虚拟时钟与 `d300_a_uart_bps()` 推导，非硅级波特率时钟计数。
- `FSET`/`FLD`/`FLST` 发送 FIFO 重传状态机、`FCR1:FTIE`/`FDRQ`/`FLSTE` 与双 FIFO 独立物理缓冲仍未建模；SCR:RIE 字节视图位偏移依固件实测、未做硅级测定。

## 5. 复现

`QEMU=<qemu-system-fr> python3 qemu-fr/tools/probe_r82_uart_frii_idle.py`
