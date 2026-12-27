# Round 83 — FR80 MB91610 UART FCR0:FSET/FLD/FLST 发送 FIFO 重传控制模型

> 日期：2026-12-28　|　基线：Round 82（`442490e`）→ Round 83
> 单智能体串行、默认关、零回归；不改任何受跟踪运行产物 JSON。

## 1. 缺口与一手规格

[`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队已纳入 Cypress/Infineon **MB91610 Series FR80 Hardware Manual**（CM71-10148 / Spec. # 002-04478 Rev.*A）。Round 71 落地 FCR1.FSEL / FCR0.FE / FBYTE 相等匹配触发，Round 80 落地 FCR0/FCR1 FIFO 清零与使能控制，Round 82 落地 FCR1:FRIIE 8 时钟接收空闲检测，但三轮 §4/§5 均明确留空「`FSET`/`FLD`/`FLST` 重传语义、`FCR1:FTIE`/`FDRQ`/`FLSTE` 未建模」。本轮核对一手规格并闭环该边界：

- **Ch.24 §24.4.7 FCR1 Table 24-9**：`FSEL`(bit0) 选 FIFO，且**发送与接收 FIFO 编号相反**——`FSEL=0 → TX=FIFO1/RX=FIFO2`，`FSEL=1 → TX=FIFO2/RX=FIFO1`；`FTIE`(bit1) 发送 FIFO 中断使能、`FDRQ`(bit2) 发送 FIFO 数据请求、`FRIIE`(bit3) 接收空闲检测使能（R82）、`FLSTE`(bit4) 重传数据丢失检测使能；复位值 `00-00100`B（`FDRQ=1`）。发送 FIFO 中断条件 `FTIE && FDRQ`。
- **§24.4.8 FCR0 Table 24-23 / §24.21.10 Table 24-46**：`FE1`(bit0)/`FE2`(bit1) FIFO 使能、`FCL1`(bit2)/`FCL2`(bit3) FIFO 复位（只清对应 FIFO 内部状态与 `FCR0:FLST`，保留 FCR1/FCR0 其它位）、`FSET`(bit4) 发送 FIFO 读指针保存（写 1 保存当前读指针，写 0 无效果）、`FLD`(bit5) 发送 FIFO 读指针重载（把 FSET 保存点重载到读指针以在通信错误后重发；须 `FLST=0` 且 FIFO 禁能/发送未进行，重载完成该位清 0）、`FLST`(bit6) 重传数据丢失标志。
- **FLST 置位/复位条件（Table 24-46）**：`FLSTE=1` 且发送 FIFO 写指针 == FSET 保存的读指针时向 FIFO 写数据 → `FLST=1`（覆盖 FSET 保存点，使 FLD 不可再重传）；复位为「写 1 到 `FCR0:FLST` 位」或「FIFO 复位（`FCLx=1`）」，仅对应 TX FIFO 的 `FCLx` 清 FLST，另一 FIFO 的 `FCLx` 不清。

**固件实测对齐**：客户机自然启动 UART1 写 `FCR1(+0x0e)=0x04`（`FSEL=0`、`FTIE=0`、`FDRQ=1`、`FRIIE=0`、`FLSTE=0`）、`FCR0(+0x0f)=0x0c/0x0d/0x0f/0x00`，`FSET`/`FLD`/`FLST` 位自然恒 0，故重传丢失/重载无自然事件源；其门控语义由 38 条手册样例经真实纯函数确定性覆盖（含 `FSEL` 选 TX/RX 相反、`FSET` 写 0 保持、`FLSTE=1 && wp==saved_rp` 置 FLST、按 FSEL 仅对应 `FCLx` 清 FLST、`FLST=1` 阻断 FLD 重载、`FTIE && FDRQ` 中断门控等正反事实）。

## 2. 落地内容（默认关）

- 新增 `qemu-fr/hw/fr/d300_uart_rtx.c/.h` 与 `hw/fr/meson.build` 条目，11 个纯函数（沿用 Round 80 位表，include `d300_uart_fcr.h`）：
  - `d300_uart_rtx_tx_fifo` / `_tx_fe_mask` / `_tx_fe_on`：`FSEL` 选 TX FIFO 与其 FE 门控；
  - `d300_uart_rtx_flste_enabled` / `_fdrq` / `_tx_irq`：`FLSTE`/`FDRQ` 与发送 FIFO 中断 `FTIE && FDRQ`；
  - `d300_uart_rtx_fset_save`：FSET 保存当前读指针；
  - `d300_uart_rtx_flst_on_tdr`：`FLSTE=1 && saved_valid && wp==saved_rp` 置 FLST；
  - `d300_uart_rtx_flst_clr` / `_flst_clr_on_fcl`：写 1 FLST 与按 FSEL 对应 `FCLx` 复位 FLST；
  - `d300_uart_rtx_fld_reload`：FLD 重载读指针（须 `!FLST && !tx_fe_on && saved_valid`）。
- `hw/fr/nikon_d300.c`：`D300AUart` 增 `rtx` / `rtx_rp` / `rtx_wp` / `rtx_saved_rp` / `rtx_saved_valid` / `rtx_flst`（默认 0/false），由 `D300_A_UART_RTX=1` 置位；仅 UART1（`reg_size>=16`）在 FCR/FBYTE 写路径调用 `d300_a_uart_rtx_on_fcr0`（FSET 保存、FLST/FCL 复位、FLD 重载），在 TDR 写路径按 `flst_on_tdr` 判 FLST 并推进写指针，在发送移位启动处推进读指针；`D300_A_UART_RTX_LOG=1` 输出 `RTX-STATE` 诊断行；`D300_A_UART_RTX_SELFTEST=1` 在 `d300_a_init` 一次性重放 38 条手册样例。无新定时器、无伪造 IRQ；默认 `rtx==0` 逐字节沿用原路径、零改动。
- 同步 `qemu-fr/docs/device-env-vars.md(.en.md)` 三旋钮 `D300_A_UART_RTX` / `_LOG` / `_SELFTEST`。
- `audit_boundaries.py`：`device_vars=222`（较上轮 +3，本轮 3 旋钮全部已文档化）、`undocumented_device=35`（未增）。

## 3. 验证结果

确定性探针 `qemu-fr/tools/probe_r83_uart_rtx.py` **23 PASS / 0 FAIL**（artifact `results/analysis/artifacts/r83_uart_rtx/r83_uart_rtx.json`）：

- **静态 12**：C/H 锚点、接线与 meson、中英 env 文档同步、纯函数 38 条手册样例重放 0 失配、FSEL 选 TX/RX 相反、FSET 写 0 保持、FLST 置位/复位门控、FLD 重载门控与 FTIE&&FDRQ 中断门控正反事实非恒真。
- **动态 11**（真实 `d300-a` QEMU）：
  1. `D300_A_UART_RTX=1 + _SELFTEST=1`：38 条 `FR-UART-RTX-TEST` 经真实纯函数全部 PASS，tag/fcr1/fcr0/sv/rp/wp/srp/flst/expect 逐条一致；
  2. `D300_A_UART_RTX=1 + _LOG=1`：客户机自然写 FCR/TDR 产生 160 条 `RTX-STATE` 行（`fcr`/`fcr0`/`tdr` 三类事件），`fcr0` 取值 `[0x00,0x0c,0x0d,0x0f]`、`fe_on` 取 0/1 非恒真，逐行按纯函数 + 指针状态机重放 0 失配；自然 `FSET/FLD/FLST` 写位恒 0（如实记为无自然事件源边界）；
  3. 默认关 + `_LOG=1` + 同刺激：0 条 `RTX-STATE`（默认路径零改动反事实）。

**快速验证全绿**：`wsl_build.sh -Werror` 编译全绿；`--spi-selftest` 20/20、`--spi-duplex` 默认 PASS、`probe_acpu_uarts.py` 7/7、`probe_r71_uart_fbyte_trig.py` 13/13、`probe_r72_bsm.py` 16/16、`probe_r73_icr.py` 22/22、`probe_r74_dim.py` 23/23、`probe_r75_icu_levels.py` 21/21、`probe_r76_tbr_vectors.py` 25/25、`probe_r77_uart_ssr_ore.py` 22/22、`probe_r78_uart_tx_tdre_tbi.py` 20/20、`probe_r79_uart_frame_fmt.py` 21/21、`probe_r80_uart_fcr_ctrl.py` 21/21（复跑）、`probe_r81_uart_smr_mode.py` 19/19、`probe_r82_uart_frii_idle.py` 21/21；`audit_assertions.py` 254 探针 0 FAIL / 75 既有 WARN（新探针 0 WARN）；`audit_boundaries.py` 新 3 旋钮全部已文档化；文档相对链接检查本轮 0 broken。按约定未跑全量 `gate_all.sh`（83 < 123）。

## 4. 仍开放

- 客户机自然启动 `FCR0:FSET/FLD/FLST` 与 `FCR1:FTIE/FLSTE` 写位恒 0，重传丢失/指针重载无自然事件源，仍为纯函数/诊断层验证；FCR1/FCR0 双 FIFO 独立物理缓冲未建（仍单一 `rx_buf`），指针为 6 位环形诊断快照而非硅级 FIFO 深度；字节视图映射依固件推定、未做真机硅级测定。
- 时序 P2 其他边界（自主逐位波形/停止位、Φ 真机测定、双 FIFO 物理缓冲、TOPPERS/ASP µITRON 事件标志语义核对）仍开放。

## 5. 复现

`QEMU=<qemu-system-fr> python3 qemu-fr/tools/probe_r83_uart_rtx.py`
