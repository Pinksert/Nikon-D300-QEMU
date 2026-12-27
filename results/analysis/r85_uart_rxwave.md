# Round 85 — FR80 MB91610 UART 逐位 RX NRZ 波形采样与 PE/FRE 误码检测引擎

> 日期：2026-12-28　|　基线：Round 84（`73e9e4b`）→ Round 85
> 单智能体串行、默认关、零回归；不改任何受跟踪运行产物 JSON。

## 1. 缺口与一手规格

[`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队已纳入 Cypress/Infineon **MB91610 Series FR80 Hardware Manual**（CM71-10148 / Spec. # 002-04478 Rev.*A）。Round 77 落地 SSR 接收溢出 ORE/RDRF/REC 清除，但 [`KNOWN_ISSUES.md`](../../KNOWN_ISSUES.md) §4 明确留空「**未做 PE（校验错，仅 mode 0 且 `ESCR:PEN=1`）与 FRE（停止位为 L）的逐位波形级误码注入**」；Round 84 落地逐位 TX NRZ 波形引擎，仅覆盖发送端。本轮补齐接收端逐位采样与误码检测，与 Round 84 构成收发两端逐位逻辑电平规格：

- **Ch.24 §24.5.1 Fig.24-13（Occurrence of Reception Interrupts and Flag Set Timing）**：串行接收逐位时序为「空闲 mark=1 → 起始 space=0 → 数据位（LSB 或 MSB first）→ 校验位（可选）→ 停止 mark=1（1..4 位）」；误码发生时 RDR 数据无效。
- **§24.4.3 Table 24-7（SSR）**：`PE`（bit5）校验错、`FRE`（bit4）帧错、`ORE`（bit3）溢出、`RDRF`（bit2）接收满、`REC`（bit7）写 1 清 `PE/FRE/ORE` 且读恒 0。
- **§24.4.2 Table 24-6 / §24.4.4 Table 24-8 / §24.6 Fig.24-21**：`SMR:MD/BDS` 决定位序（异步固定 LSB first、仅同步 mode 2 且 `BDS=1` 为 MSB first）；`ESCR:INV` 整体反相 NRZ；`L2L1L0` 数据位宽 8/5/6/7/9；`PEN` 仅 mode 0 有效、`P` 选偶/奇校验；停止位数 `1+SBL+2*ESBL`（1..4）。
- **§24.5 Table 24-12**：接收中断条件 `RIE=1 && (RDRF|PE|FRE|ORE)`。

**规格口径**：`bits[]` 为逐位 0/1 逻辑电平序列，位位置与 Round 84 `d300_uart_wave_bit()` 一致（pos0=起始、1..data_bits=数据、data_bits+1=可选校验、其余=停止）；采样先按 `ESCR:INV` 去反相，起始位非 space 或任一停止位非 mark 判 `FRE(0x10)`，仅 mode 0 且 `PEN=1` 时按数据位重算偶/奇校验、不符判 `PE(0x20)`；SSR 更新组合 Round 77 `d300_uart_ore_on_rx()` 的 ORE/RDRF/REC 语义。

## 2. 落地内容（默认关）

- 新增 `qemu-fr/hw/fr/d300_uart_rxwave.c/.h` 与 `hw/fr/meson.build` 条目，7 个纯函数（复用 Round 77 `d300_uart_ore.h`、Round 79 `d300_uart_fmt.h`、Round 81 `d300_uart_smr.h`、Round 84 `d300_uart_wave.h`）：
  - `d300_uart_rxwave_deinv`：按 `ESCR:INV` 去反相还原真实 NRZ 电平；
  - `d300_uart_rxwave_start_ok` / `_stop_ok`：起始位 space 与全部停止位 mark 电平核验；
  - `d300_uart_rxwave_decode`：按 SMR 位序组装数据位；
  - `d300_uart_rxwave_parity_ok`：mode 0 且 `PEN=1` 时重算偶/奇校验并比对；
  - `d300_uart_rxwave_errors`：综合 `FRE(0x10)` 与 `PE(0x20)` 掩码；
  - `d300_uart_rxwave_ssr_on_frame`：组合 Round 77 ORE/RDRF/REC 与 PE/FRE 的 SSR 更新。
- `hw/fr/nikon_d300.c`：`D300AUart` 增 `rxwave`（默认 0），由 `D300_A_UART_RXWAVE=1` 置位；仅 UART1（`reg_size>=16`）在 RX 字节路径按当前 `SMR`/`ESCR`/接收字节调用 `d300_a_uart_rxwave_diag` 输出 `RXWAVE-STATE` 诊断行（逐位波形由 Round 84 `d300_uart_wave_bit()` 按当前寄存器生成）；`D300_A_UART_RXWAVE_SELFTEST=1` 在 `d300_a_init` 一次性重放 14 条手册样例。无新定时器、无伪造 IRQ；默认 `rxwave==0` 逐字节沿用原路径、零改动。
- 同步 `qemu-fr/docs/device-env-vars.md(.en.md)` 三旋钮 `D300_A_UART_RXWAVE` / `_LOG` / `_SELFTEST`。
- `audit_boundaries.py`：`device_vars=228`（+3 全部已文档化）、`undocumented_device=35` 不增。

## 3. 验证结果

确定性探针 `qemu-fr/tools/probe_r85_uart_rxwave.py` **20 PASS / 0 FAIL**（artifact `results/analysis/artifacts/r85_uart_rxwave/r85_uart_rxwave.json`）：

- **静态 9**：C/H 锚点、接线与 meson、中英 env 文档同步、独立 Python 规格重放 14 条手册样例 0 失配、FRE 与 PE 正交、ESCR:INV 去反相、仅 mode0+PEN 校验收紧、ORE 组合与 REC 读恒 0 正反事实非恒真。
- **动态 11**（真实 `d300-a` QEMU）：
  1. `D300_A_UART_RXWAVE=1 + _SELFTEST=1`：14 条 `FR-UART-RXWAVE-TEST` 经真实纯函数全部 PASS，tag/参数/期望逐条一致（含 8N1 停止位低、起始位高、8E2 校验翻转、8E2 双错、INV 正误、mode2 9bit MSB、8O1 INV 校验错、ORE 组合、REC 读 0）；
  2. `D300_A_UART_RXWAVE=1 + _LOG=1`：经 UART1 AF_UNIX 字节注入 `[0x55,0xAA,0x00,0xFF,0x01,0x03,0x05,0x81,0x7E]` 触发 9 条 `RXWAVE-STATE` 行，逐行按独立 Python 逐位采样纯函数重放 0 失配；`data_dist=[0,1,3,5,85,126,129,170,255]` 非恒真，`ssr_in_dist=[0x80]`（REC 读恒 0 在真实 RX 路径获验）；自洽波形下 0 条 PE/FRE 误报；
  3. 默认关 + `_LOG=1` + 同注入：0 条 `RXWAVE-STATE`（默认路径零改动反事实）。

**快速验证全绿**：`wsl_build.sh -Werror` 编译全绿；`--spi-selftest` 20/20、`--spi-duplex` 默认 PASS、`probe_acpu_uarts.py` 7/7、`probe_r71..r84` 全 0 FAIL（含 r84 21/21）、`probe_r85_uart_rxwave.py` 20/20；`audit_assertions.py` 256 探针 0 FAIL / 75 既有 WARN（新探针 0 WARN）；`audit_boundaries.py` `device_vars=228`/`undocumented_device=35`；文档相对链接检查 635 条 0 broken。按约定未跑全量 `gate_all.sh`（85 < 123）。

## 4. 仍开放

- 诊断行由当前 `SMR`/`ESCR` 与接收字节生成自洽 NRZ 位序列，经纯函数采样核验收发一致性；真实 UART1 线上 PE/FRE 误码注入需外部逐位波形/线级故障激励，仍为纯函数/诊断层验证；本引擎处理逐位 0/1 逻辑电平而非硅级电压/边沿定时波形，Φ 真机未测定、未做硅级测定。
- 时序 P2 其他边界（脱离客户机 CLK 的自主逐位波形定时引擎、停止位级真机测定、双 FIFO 独立物理缓冲、TOPPERS/ASP µITRON 事件标志语义核对）仍开放。

## 5. 复现

`QEMU=<qemu-system-fr> python3 qemu-fr/tools/probe_r85_uart_rxwave.py`
