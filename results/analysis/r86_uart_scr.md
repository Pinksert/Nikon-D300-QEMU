# Round 86 — FR80 MB91610 UART SCR 控制位解码与中断使能聚合模型

> 日期：2026-12-28　|　基线：Round 85（`2ea5438`）→ Round 86
> 单智能体串行、默认关、零回归；不改任何受跟踪运行产物 JSON。

## 1. 缺口与一手规格

[`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队已纳入 Cypress/Infineon **MB91610 Series FR80 Hardware Manual**（CM71-10148 / Spec. # 002-04478 Rev.*A）。Round 77/78/82/83 反复在 [`KNOWN_ISSUES.md`](../../KNOWN_ISSUES.md) §4 留下同一条边界：「**SCR:RIE/TIE/TBIE/UPCL 字节视图位偏移沿用固件实测、未照搬手册强行接管**」——此前所有 UART 模型均以布尔入参或沿用已有 `u->regs[2]` 实测位偏移，从未为 `SCR(+2)` 本身建立一手规格层的控制位解码与中断使能聚合。本轮补齐该寄存器级纯函数诊断层：

- **Ch.24 §24.4 Table 24-3（Bit Assignment of UART）**：SCR 占 16 位寄存器高字节 `bit15..8`（映射到字节视图 `bit7..0`），SMR 占低字节。
- **Ch.24 §24.4.1「Serial Control Register (SCR)」/ §24.13.1 Table 24-18**（同系列 CSIO SCR 位名与读写语义对照）：
  - `UPCL`（`bit15→bit7`，Programmable clear，写 1 清发送状态、读恒 0）；
  - `RIE`（`bit12→bit4`，接收中断使能）、`TIE`（`bit11→bit3`，发送中断使能）、`TBIE`（`bit10→bit2`，发送总线空闲中断使能）；
  - `RXE`（`bit9→bit1`，接收使能）、`TXE`（`bit8→bit0`，发送使能）。
- **§24.4.3 Table 24-7 / §24.5 Table 24-12**：SCR 中断使能位与 SSR 状态位组合决定接收中断 `RIE && (RDRF|PE|FRE|ORE)`、发送中断 `TIE && TDRE`、总线空闲中断 `TBIE && TBI`；`UPCL=1` 置 `TDRE/TBI`（Round 78）。

**规格口径**：9 个纯函数按 16 位 SCR 高字节视图解码 6 个控制位并聚合 3 类中断请求；SSR 位定义沿用 Round 77 `d300_uart_ore.h`。仅输出 `SCR-STATE` 诊断，**不接管既有中断仲裁、定时器或 `tx_irq_en` 路径**（现有 UART3 `tx_irq_en` 沿用固件实测 bit4 语义，本模型不改）。

## 2. 落地内容（默认关）

- 新增 `qemu-fr/hw/fr/d300_uart_scr.c/.h` 与 `hw/fr/meson.build` 条目，9 个纯函数（`d300_uart_scr_upcl` / `_rxe` / `_txe` / `_rie` / `_tie` / `_tbie` / `_rx_irq` / `_tx_irq` / `_idle_irq`）与 `d300_uart_scr_selftest()`。
- `hw/fr/nikon_d300.c`：`D300AUart` 增 `scr`（默认 0），由 `D300_A_UART_SCR=1` 置位；仅 UART1（`reg_size>=16`）在 `SCR(+2)` 写路径且 `D300_A_UART_SCR_LOG=1` 时输出 `SCR-STATE scr/ssr/flags/irq` 诊断行；`D300_A_UART_SCR_SELFTEST=1` 在 `d300_a_init` 一次性重放 16 条手册样例。无新定时器、无伪造 IRQ、不改既有中断仲裁；默认 `scr==0` 逐字节沿用原路径、零改动。
- 同步 `qemu-fr/docs/device-env-vars.md(.en.md)` 三旋钮 `D300_A_UART_SCR` / `_LOG` / `_SELFTEST`。
- `audit_boundaries.py`：`device_vars=231`（+3 全部已文档化）、`undocumented_device=35` 不增。

## 3. 验证结果

确定性探针 `qemu-fr/tools/probe_r86_uart_scr.py` **18 PASS / 0 FAIL**（artifact `results/analysis/artifacts/r86_uart_scr/r86_uart_scr.json`）：

- **静态 11**：C/H 锚点、接线与 meson、中英 env 文档同步、独立 Python 规格重放 16 条手册样例 0 失配、`UPCL/RXE/TXE/RIE/TIE/TBIE` 各位独立非恒真、三类中断与 RIE/TIE/TBIE 及 SSR 正交、接收中断四标志 PE/FRE/ORE/RDRF 均非恒真（反事实）。
- **动态 7**（真实 `d300-a` QEMU）：
  1. `D300_A_UART_SCR=1 + _SELFTEST=1`：16 条 `FR-UART-SCR-TEST` 经真实纯函数全部 PASS，tag/参数/期望逐条一致（含复位 0、全使能、UPCL、接收四标志、RIE 关闭反事实、REC 读 0、TIE/TBIE 正反事实、保留位忽略）；
  2. `D300_A_UART_SCR=1 + _LOG=1`：客户机自然写 UART1(`0x00080`) `SCR(+2)` 产生 7 条 `SCR-STATE` 行，scr 取值 `[0x20,0x80,0xA0,0xB0,0xB2,0xB3]`（6 值非恒真）、ssr 取 `0x00/0x80`、flags 取 `0x00/0x01/0x09/0x0B/0x0F`，逐行按独立 Python 纯函数重放 0 失配；
  3. 默认关 + `_LOG=1` + 同刺激：0 条 `SCR-STATE`（默认路径零改动反事实）。

**快速验证全绿**：`wsl_build.sh -Werror` 编译全绿；`--spi-selftest` 20/20、`--spi-duplex` 默认 PASS、`probe_acpu_uarts.py` 7/7、`probe_r71..r85` 全 0 FAIL、`probe_r86_uart_scr.py` 18/18；`audit_assertions.py` 257 探针 0 FAIL / 75 既有 WARN（新探针 0 WARN）；`audit_boundaries.py` `device_vars=231`/`undocumented_device=35`；文档相对链接检查 985 条本轮 0 broken（仅历史 `docs/03-frbox.md` 1 条）。按约定未跑全量 `gate_all.sh`（86 < 123）。

## 4. 仍开放

- 本模型为手册口径的纯函数解码与中断使能聚合诊断层，不接管现有中断仲裁；`SCR:RIE/TIE/TBIE/UPCL` 字节视图位偏移仍沿用固件实测（客户机自然 `SCR` 含 `UPCL=1` 与 `RIE/TIE/TBIE` 组合，未据此改写 IRQ 投递），未做真机硅级测定。
- 时序 P2 其他边界（脱离客户机 CLK 的自主逐位波形定时引擎、停止位级真机测定、双 FIFO 独立物理缓冲、TOPPERS/ASP µITRON 事件标志语义核对）仍开放。

## 5. 复现

`QEMU=<qemu-system-fr> python3 qemu-fr/tools/probe_r86_uart_scr.py`
