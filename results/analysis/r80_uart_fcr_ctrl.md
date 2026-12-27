# Round 80 — FR80 MB91610 UART FCR0/FCR1 FIFO 清零与使能控制模型

> 日期：2026-12-28　|　基线：Round 79（`a5c8711`）→ Round 80
> 单智能体串行、默认关、零回归；不改任何受跟踪运行产物 JSON。

## 1. 缺口与一手规格

[`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队已纳入 Cypress/Infineon **MB91610 Series FR80 Hardware Manual**（CM71-10148 / Spec. # 002-04478 Rev.*A）。Round 71 落地 FCR1.FSEL / FCR0.FE / FBYTE 相等匹配触发，但 §5 明确保留「FSET/FLD/FLST 重传语义、双 FIFO 独立缓冲均未建模（当前仍单一 `rx_buf`）」，且既有 FCR0 写路径只用 `FE1(bit0)` 门控与 `FCL1(bit2)` 清单一缓冲，未按 `FSEL` 精确选择 `FE1/FE2` 与 `FCL1/FCL2`。本轮核对一手规格并闭环 `FSEL/FEx/FCLx` 控制位部分：

- **Ch.24 §24.4.7 FCR1（+0x0e，16 位高半字节的字节视图，bit4..0）**：`FSEL`(bit0)、`FTIE`(bit1)、`FDRQ`(bit2)、`FRIIE`(bit3)、`FLSTE`(bit4)；`FSEL=0 → RX=FIFO2/FBYTE2(+0x0c)/FE2`，`FSEL=1 → RX=FIFO1/FBYTE1(+0x0d)/FE1`。
- **Ch.24 §24.4.8 FCR0（+0x0f，低半字节字节视图，bit6..0）**：`FE1`(bit0)、`FE2`(bit1)、`FCL1`(bit2，写 1 清 FIFO1)、`FCL2`(bit3，写 1 清 FIFO2)、`FSET`(bit4)、`FLD`(bit5)、`FLST`(bit6)。
- **§24.5 Table 24-12**：按 `FSEL` 选中的 RX FIFO 对应的 `FEx` 为接收 FIFO 使能门控，`FCLx` 写 1 清对应 FIFO 数据与中断请求。

**固件实测对齐**：`r11_odd_rx.log` UART1 初始化序列 `wr 0x0008e=0x04`（`FSEL=0`）、`wr 0x0008f = 0x0c→0x0d→0x0f→0x00` 周期复现：`0x0c`=`FCL1|FCL2`（清 FIFO1/FIFO2，`FE1=FE2=0` 禁能）、`0x0d`=再置 `FE1`、`0x0f`=再置 `FE2`（使能 RX FIFO2）、`0x00`=全关。按 `FSEL=0` 解码得 `fe/en=0,0,1,0`、`clr=1,1,1,0`，确认位定义与触发门控来自真实固件；严格一手语义加厚而非照搬偏移。

## 2. 落地内容（默认关）

- 新增 `qemu-fr/hw/fr/d300_uart_fcr.c/.h` 与 `hw/fr/meson.build` 条目，6 个纯函数：
  - `d300_uart_fcr_rx_fifo(fcr1)`：`FSEL` → 当前 RX FIFO 编号（0=FIFO2，1=FIFO1）；
  - `d300_uart_fcr_rx_fe_mask(fcr1)`：`FSEL=0→FE2(0x02)` / `1→FE1(0x01)`；
  - `d300_uart_fcr_rx_clr_mask(fcr1)`：`FSEL=0→FCL2(0x08)` / `1→FCL1(0x04)`；
  - `d300_uart_fcr_rx_enabled(fcr0, fcr1)`：选中 FIFO 的 `FEx` 是否置位；
  - `d300_uart_fcr_rx_clear_on_write(fcr0, fcr1)`：本次 FCR0 写是否含选中 FIFO 的 `FCLx=1`；
  - `d300_uart_fcr_fifo_clear(fcr0, fifo)`：指定 FIFO 编号的 `FCLx`（反事实对照「非选中 FIFO 的 FCLx 不清当前 RX」）。
- `hw/fr/nikon_d300.c`：`D300AUart` 增 `int fcr_ctrl`（默认 0），在 `d300_a_uart_add()` 由 `D300_A_UART_FCR_CTRL=1` 置位；`d300_a_uart_write()` 的 `+0x0f` 写分支在 `u->fcr_ctrl && u->reg_size >= 16`（UART1）时以纯函数判 `!en || clr` 复位单 `rx_buf` 与挂起 IRQ（另一 FIFO 的 `FCLx=1` 不清当前 RX），`D300_A_UART_FCR_CTRL_LOG=1` 输出 `FCR-CTRL fcr0/fcr1/rx_fifo/fe/clr/en` 诊断行；`D300_A_UART_FCR_CTRL_SELFTEST=1` 在 `d300_a_init` 一次性重放 20 条手册/固件样例。无新定时器、无伪造 IRQ。
- 同步 `qemu-fr/docs/device-env-vars.md(.en.md)` 三旋钮 `D300_A_UART_FCR_CTRL` / `_LOG` / `_SELFTEST`。
- 默认关（`u->fcr_ctrl == 0`）逐字节沿用原 FCR0 写路径，零回归。

## 3. 验证结果

确定性探针 `qemu-fr/tools/probe_r80_uart_fcr_ctrl.py` **21 PASS / 0 FAIL**（连续 3 次一致；artifact `results/analysis/artifacts/r80_uart_fcr_ctrl/r80_uart_fcr_ctrl.json`）：

- **静态 13**：C/H 锚点、nikon_d300.c 接线、meson/中英 env 文档同步、纯函数 20 条手册/固件样例重放 0 失配、FSEL 选 FE/FCL 非恒真、固件序列 `0x0c→0x0d→0x0f→0x00` 解码、FCL1/FCL2 选择性清零反事实。
- **动态 8**（真实 `d300-a` QEMU）：
  1. `D300_A_UART_FCR_CTRL=1 + _SELFTEST=1`：20 条 `FR-UART-FCR-TEST` 经真实纯函数全部 PASS，tag/fcr1/fcr0/fifo/expect 逐条一致；
  2. 客户机自然写 FCR0 + `_LOG=1`：全部 `FCR-CTRL` 行按纯函数重放 0 失配；UART1 自然序列命中 `0x0c/0x0d/0x0f` 多种值且 `fe/en` 取值非恒真；自然 FCR0 写恒带 `FCL1|FCL2` 清零（`clr=1`），`clr=0` 由 `fw_04_clr_fsel0_no`/`fw_08_clr_fsel1_no` 反事实样例确定性覆盖；
  3. 默认关 + `_LOG=1` + 同刺激：0 条 `FCR-CTRL`（默认路径零改动反事实）。

**快速验证全绿**：`wsl_build.sh -Werror` 编译全绿；`--spi-selftest` 20/20、`--spi-duplex` 默认 PASS、`probe_acpu_uarts.py` 7/7、`probe_r71_uart_fbyte_trig.py` 13/13、`probe_r72_bsm.py` 16/16、`probe_r73_icr.py` 22/22、`probe_r74_dim.py` 23/23、`probe_r75_icu_levels.py` 21/21、`probe_r76_tbr_vectors.py` 25/25、`probe_r77_uart_ssr_ore.py` 22/22、`probe_r78_uart_tx_tdre_tbi.py` 20/20、`probe_r79_uart_frame_fmt.py` 21/21；`audit_assertions.py` 251 探针 0 FAIL / 75 既有 WARN（新探针 0 WARN）；`audit_boundaries.py` 新 3 旋钮全部已文档化（device_vars=213 / undocumented_device=35）；文档相对链接检查本轮 0 broken。按约定未跑全量 `gate_all.sh`（80 < 123）。

## 4. 仍开放

- 双 FIFO 独立物理缓冲未建（仍为单一 `rx_buf`），`FSET`/`FLD`/`FLST` 重传与状态语义、`FCR1:FRIIE` 8 时钟接收空闲中断、`FTIE`/`FDRQ`/`FLSTE` 均未建模；字节视图映射依固件写入序列与 Table 24-3 推定，未做真机硅级测定。
- 仅 UART1（`reg_size>=16`，FCR1=+0x0e/FCR0=+0x0f）接入 FCR0 控制模型；UART0/UART3 沿用原路径。

## 5. 复现

`QEMU=<qemu-system-fr> python3 qemu-fr/tools/probe_r80_uart_fcr_ctrl.py`
