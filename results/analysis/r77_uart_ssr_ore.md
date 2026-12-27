# Round 77 — FR80 MB91610 UART SSR 接收溢出（ORE）/ REC 误码清除模型

> 日期：2026-12-28　|　基线：Round 76（`c5b91d8`）→ Round 77
> 单智能体串行、默认关、零回归；不改任何受跟踪运行产物 JSON。

## 1. 缺口与一手规格

[`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队已纳入 Cypress/Infineon **MB91610 Series FR80 Hardware Manual**（CM71-10148 / Spec. # 002-04478 Rev.*A），Round 71 已落地其 Ch.24 FBYTE 相等匹配；但同一章的 **SSR 接收溢出/误码清除位语义**尚未落到设备模型。本轮核对一手规格：

- **Ch.24 §24.4.3 Table 24-7（Serial Status Register，16 位 SSR 高字节视图即寄存器 +0）**：
  - bit7 `REC`（写 1 清 `PE(0x20)/FRE(0x10)/ORE(0x08)`，写 0 无效果，读恒 0）；
  - bit2 `RDRF`（RDR 装载后置 1，读 RDR 清 0）；
  - bit3 `ORE`（溢出错误）、bit4 `FRE`（帧错误）、bit5 `PE`（校验错误）、bit1 `TDRE`、bit0 `TBI`；
  - 初值 `0-000011_B`（TDRE=1）。
- **§24.5.1 Fig.24-13**：`An overrun error occurs when the next data is transferred before reception data is read (RDRF = 1)`；误码发生时 RDR 数据无效。
- **§24.5 Table 24-12**：RDRF 或 PE/FRE/ORE 且 `SCR:RIE=1` 时输出接收中断；RDRF 由读 RDR（FIFO 模式读到空）清除，误码由写 1 到 `SSR:REC` 清除。

这与既有 A-CPU UART 模型 `u->regs[0]` 的位布局（TDRE=`0x02`、RDRF=`0x04`、ORE/FRE/PE=`0x38`、REC=`0x80`）完全吻合，是一次严格的一手语义加厚而非照搬偏移。

## 2. 落地内容（默认关）

- 新增 `qemu-fr/hw/fr/d300_uart_ore.c/.h` 与 `hw/fr/meson.build` 条目，5 个纯函数：
  - `d300_uart_ore_on_rx(ssr, rdrf_was_set)`：RDRF 置 1；若 `rdrf_was_set=1` 再置 ORE（Fig.24-13）；REC 位读恒 0 不锁存；
  - `d300_uart_ore_on_rdr_read(ssr, fifo_empty)`：FIFO 空时清 RDRF、保留 ORE；
  - `d300_uart_ore_on_rec_write(ssr, b)`：`b & 0x80` 清 `0x38`，写 0 无效果；
  - `d300_uart_ore_ssr_read(ssr)`：REC 位读回恒 0；
  - `d300_uart_ore_rx_irq(ssr, rie)`：`RIE=1 && (RDRF | PE/FRE/ORE)`。
- `hw/fr/nikon_d300.c`：`D300AUart` 增 `int ssr_ore`（默认 0），在 `d300_a_uart_add()` 由 `D300_A_UART_ORE=1` 置位；`d300_a_uart_rx_poll()`（RX 到达）、`d300_a_uart_read()`（SSR 读 / RDR 读）、`d300_a_uart_write()`（SSR 写 REC）仅在 `u->ssr_ore` 时走上述纯函数并输出 `ORE-SSR rx/rec/rdr` 诊断行；`D300_A_UART_ORE_SELFTEST=1` 在 `d300_a_init` 一次性重放 12 条手册样例。
- 同步 `qemu-fr/docs/device-env-vars.md(.en.md)` 三旋钮 `D300_A_UART_ORE` / `_LOG` / `_SELFTEST`。
- 默认关（`u->ssr_ore == 0`）逐字节沿用原 SSR 读写/RX 路径，零回归。

## 3. 验证结果

确定性探针 `qemu-fr/tools/probe_r77_uart_ssr_ore.py` **22 PASS / 0 FAIL**（连续 3 次一致；artifact `results/analysis/artifacts/r77_uart_ssr_ore/r77_uart_ssr_ore.json`）：

- **静态 10**：C/H 锚点、nikon_d300.c 接线、meson/中英 env 文档同步、纯函数 12 条 FR80 手册样例重放 0 失配、ORE/RDRF/REC/中断四组非恒真反事实。
- **动态 12**（真实 `d300-a` QEMU）：
  1. `D300_A_UART_ORE=1 + _SELFTEST=1`：12 条 `FR-UART-ORE-TEST` 经真实纯函数全部 PASS；
  2. `d300-a` UART1/UART3 4 字节帧刺激 + `D300_A_UART_ORE=1 + _LOG=1`：共 18 条 `ORE-SSR` 事件（8 rx / 6 rec / 4 rdr），按三个 UART 初值（UART3 `TDRE=1`）逐行时序重放 0 失配；首字节 `rdrf_was=0 ore=0`，后续字节 `rdrf_was=1 ore=1`（`0x04→0x0C`、`0x06→0x0E`），溢出非恒真；客户机自然写 `SSR=0x80` 进入 REC 路径且读回 bit7=0；客户机自然读 RDR 时 `fifo=0` 清 RDRF 而保留 ORE（`0x0E→0x0A`）；
  3. 默认关 + `_LOG=1` + 同刺激：0 条 `ORE-SSR`（默认路径零改动反事实）。

**快速验证全绿**：`wsl_build.sh -Werror` 编译全绿；`--spi-selftest` 20/20、`--spi-duplex` 默认 PASS、`probe_acpu_uarts.py` 7/7、`probe_r71_uart_fbyte_trig.py` 13/13（连续 3 次）、`probe_r72_bsm.py` 16/16、`probe_r73_icr.py` 22/22、`probe_r74_dim.py` 23/23、`probe_r75_icu_levels.py` 21/21、`probe_r76_tbr_vectors.py` 25/25；`audit_assertions.py` 248 探针 0 FAIL / 75 既有 WARN（新探针 0 WARN）；`audit_boundaries.py` 新 3 旋钮全部已文档化（device_vars=204 / undocumented_device=35）；文档相对链接检查 917 条仅 1 条既有归档断链、本轮 0 broken。按约定未跑全量 `gate_all.sh`（77 < 123）。

## 4. 仍开放

- 未做 PE（校验错，仅 mode 0 且 `ESCR:PEN=1`）与 FRE（停止位为 L）的逐位波形级误码注入；当前模型覆盖 ORE 与 REC 清除、RDRF 读清及中断条件。
- 未做真机硅级测定；客户机自然 REC 清已置位 ORE 的时序受 UART1 ISR 与 socket 投递竞争影响，故该组合仅由 12 条纯函数自检确定性覆盖，不以偶发时序事件充数。
