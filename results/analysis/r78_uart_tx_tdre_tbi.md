# Round 78 — FR80 MB91610 UART SSR 发送侧 TDRE/TBI 状态机模型

> 日期：2026-12-28　|　基线：Round 77（`3426fd7`）→ Round 78
> 单智能体串行、默认关、零回归；不改任何受跟踪运行产物 JSON。

## 1. 缺口与一手规格

[`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队已纳入 Cypress/Infineon **MB91610 Series FR80 Hardware Manual**（CM71-10148 / Spec. # 002-04478 Rev.*A），Round 71 落地 Ch.24 FBYTE 相等匹配、Round 77 落地 Ch.24 §24.4.3 SSR 接收侧 ORE/RDRF/REC；但同一章的 **SSR 发送侧 TDRE/TBI 状态机与发送中断条件**尚未落到设备模型。本轮核对一手规格：

- **Ch.24 §24.4.1 Table 24-5 / Figure 24-1（SCR）**：`TIE`（发送中断使能）、`TBIE`（发送总线空闲中断使能）、`UPCL`（可编程清，写 1 有效、读恒 0）、`TXE`/`RXE`/`RIE`。
- **Ch.24 §24.4.3 Table 24-7（SSR，16 位 SSR 高字节视图即寄存器 +0）**：
  - bit1 `TDRE`（发送数据表空，只读）：写 TDR 时清 0；数据装入发送移位寄存器、发送开始时置 1；`SCR:UPCL=1` 时置 1；
  - bit0 `TBI`（发送总线空闲）：写 TDR 时清 0；`TDRE=1` 且无发送进行中时置 1；`SCR:UPCL=1` 时置 1；
  - 初值 `0-000011_B`（TDRE=1）。
- **§24.5.3 Fig.24-16 / Fig.24-17**：TDRE 在数据装入移位寄存器、发送开始时置 1（此时可写下一字节）；TBI 在 `TDRE=1` 且总线空闲时置 1。
- **§24.5 Table 24-12**：发送中断请求 `TDRE=1 && SCR:TIE=1`、总线空闲中断请求 `TBI=1 && SCR:TBIE=1`；两者清中断请求方式均为写 TDR。

这与既有 A-CPU UART 模型 `u->regs[0]` 位布局（TDRE=`0x02`、TBI=`0x01`）完全吻合，是 Round 77 接收侧模型的发送侧对称补全，严格的一手语义加厚而非照搬偏移。

## 2. 落地内容（默认关）

- 新增 `qemu-fr/hw/fr/d300_uart_tx.c/.h` 与 `hw/fr/meson.build` 条目，6 个纯函数：
  - `d300_uart_tx_on_tdr_write(ssr)`：写 TDR 清 TDRE/TBI（保留 bit7..2 接收/误码位）；
  - `d300_uart_tx_on_shift_start(ssr)`：移位寄存器装载、发送开始置 TDRE=1、TBI 保持 0（Fig.24-16）；
  - `d300_uart_tx_on_tx_complete(ssr, busy)`：`!busy && TDRE=1` 时置 TBI=1（Table 24-7）；
  - `d300_uart_tx_on_upcl(ssr)`：UPCL=1 同时置 TDRE/TBI=1；
  - `d300_uart_tx_irq(ssr, tie)`：`TDRE && TIE`；
  - `d300_uart_tbi_irq(ssr, tbie)`：`TBI && TBIE`（Table 24-12）。
- `hw/fr/nikon_d300.c`：`D300AUart` 增 `int ssr_tx` / `int tx_shift_pending` / `int64_t tx_done_ns`（默认 0），在 `d300_a_uart_add()` 由 `D300_A_UART_TX=1` 置位；`d300_a_uart_write()` 写 TDR 时调 `d300_uart_tx_on_tdr_write()` 并按既有 `d300_a_uart_frame_ns()`（Round 68 BGR 分频周期）排定一帧时刻；`d300_a_uart_read()` 经 `d300_a_uart_tx_advance()` 在一帧后按 Fig.24-16 / Table 24-7 依次置 TDRE=1（`shift`）与 TBI=1（`idle`）；`D300_A_UART_TX_LOG=1` 输出 `TX-SSR ssr/tdr/shift/idle` 诊断行；`D300_A_UART_TX_SELFTEST=1` 在 `d300_a_init` 一次性重放 14 条手册样例。无新定时器、无伪造 IRQ。
- 同步 `qemu-fr/docs/device-env-vars.md(.en.md)` 三旋钮 `D300_A_UART_TX` / `_LOG` / `_SELFTEST`。
- 默认关（`u->ssr_tx == 0`）逐字节沿用原发送路径，零回归。

## 3. 验证结果

确定性探针 `qemu-fr/tools/probe_r78_uart_tx_tdre_tbi.py` **20 PASS / 0 FAIL**（连续 4 次一致；artifact `results/analysis/artifacts/r78_uart_tx_tdre_tbi/r78_uart_tx_tdre_tbi.json`）：

- **静态 10**：C/H 锚点、nikon_d300.c 接线、meson/中英 env 文档同步、纯函数 14 条 FR80 手册样例重放 0 失配、TDRE/TBI/UPCL/中断四组非恒真反事实。
- **动态 10**（真实 `d300-a` QEMU）：
  1. `D300_A_UART_TX=1 + _SELFTEST=1`：14 条 `FR-UART-TX-TEST` 经真实纯函数全部 PASS；
  2. 客户机自然写 TDR/SSR 并读 SSR + `D300_A_UART_TX=1 + _LOG=1`：共 18 条 `TX-SSR` 事件（`ssr/tdr/shift/idle` 四类均 ≥3），按三个 UART 初值逐行时序重放 0 失配；`tdr` 清 `0x83→0x80`（TDRE/TBI 清零）、`shift` 置 TDRE（`0x80→0x82`）、`idle` 置 TBI（`0x82→0x83`）均非恒真；`ssr` 写 `b=0x80`（REC=1）仅改接收/误码位、不动 TDRE/TBI；
  3. 默认关 + `_LOG=1` + 同刺激：0 条 `TX-SSR`（默认路径零改动反事实）。

**快速验证全绿**：`wsl_build.sh -Werror` 编译全绿；`--spi-selftest` 20/20、`--spi-duplex` 默认 PASS、`probe_acpu_uarts.py` 7/7、`probe_r71_uart_fbyte_trig.py` 13/13、`probe_r72_bsm.py` 16/16、`probe_r73_icr.py` 22/22、`probe_r74_dim.py` 23/23、`probe_r75_icu_levels.py` 21/21、`probe_r76_tbr_vectors.py` 25/25、`probe_r77_uart_ssr_ore.py` 22/22；`audit_assertions.py` 249 探针 0 FAIL / 75 既有 WARN（新探针 0 WARN）；`audit_boundaries.py` 新 3 旋钮全部已文档化（device_vars=207 / undocumented_device=35）；文档相对链接检查 918 条仅 1 条既有归档断链、本轮 0 broken。按约定未跑全量 `gate_all.sh`（78 < 123）。

## 4. 仍开放

- 设备模型中 `TDRE→TBI` 的一帧推进沿用既有 BGR 分频周期 `d300_a_uart_frame_ns()`（Φ 为显式模型旋钮、真机未测定），非硅级逐位波形；未做自主逐位 TX 波形引擎与停止位级时序。
- `SCR:UPCL` / `TIE` / `TBIE` 的字节视图位偏移未照搬手册直接接管现有 SCR（D300 寄存器布局沿用固件实测），故这三个位由纯函数与 14 条自检确定性覆盖，设备侧不强行套用手册位偏移；未做真机硅级测定。
