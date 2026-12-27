# Round 81 — FR80 MB91610 UART SMR 工作模式/时钟/位序解码模型

> 日期：2026-12-28　|　基线：Round 80（`2acabac`）→ Round 81
> 单智能体串行、默认关、零回归；不改任何受跟踪运行产物 JSON。

## 1. 缺口与一手规格

[`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队已纳入 Cypress/Infineon **MB91610 Series FR80 Hardware Manual**（CM71-10148 / Spec. # 002-04478 Rev.*A）。Round 79 落地 ESCR/SMR 帧格式解码（数据位/停止位/校验/帧长），但 §4 明确保留「`INV` 反相 NRZ 与 `BDS` MSB/LSB first 未落到逐位波形引擎」；且 SMR 的 `MD2MD1MD0` 工作模式、时钟输出 `SCKE`、输出使能 `SOE` 尚未解码。本轮核对一手规格并闭环模式/位序解码边界：

- **Ch.24 §24.4.2 Table 24-6（SMR，+3）**：`MD2MD1MD0`(bit7..5)：`000`=mode0 异步普通、`001`=mode1 异步多机、`010`=mode2 时钟同步、`011`=禁止、`100`=mode4 I²C、`101/110/111`=禁止；`SBL`(bit4)、bit3 保留恒 0、`BDS`(bit2，0=LSB first / 1=MSB first)、`SCKE`(bit1 串行时钟输出使能)、`SOE`(bit0 串行输出引脚使能)。
- **Table 24-6 模式门控**：异步模式（mode 0/1）固定 LSB first，`BDS` 不影响位序；仅 mode 2 时钟同步下 `BDS=1` 选 MSB first、`SCKE=1` 输出串行时钟；`SOE` 独立于工作模式。

**固件实测对齐**：`r11_odd_rx.log` UART1 初始化自然写 `+0x00083 = 0x4F`（`MD=010` → mode2 时钟同步、`BDS=1` MSB first、`SCKE=1`、`SOE=1`），与 Round 79 帧格式解码一致（该 SMR 下 ESCR=0x00 → 10 位帧）；严格一手语义加厚而非照搬偏移。

## 2. 落地内容（默认关）

- 新增 `qemu-fr/hw/fr/d300_uart_smr.c/.h` 与 `hw/fr/meson.build` 条目，6 个纯函数：
  - `d300_uart_smr_mode(smr)`：`MD2MD1MD0` → 模式编号 0..7；
  - `d300_uart_smr_mode_valid(mode)`：仅 0/1/2/4 合法，3/5/6/7 禁止；
  - `d300_uart_smr_sync(mode)`：同步类 mode 2/4；
  - `d300_uart_smr_msb_first(smr)`：仅 mode 2 下 `BDS=1` 为真，异步固定 LSB first；
  - `d300_uart_smr_clk_out(smr)`：仅 mode 2 下 `SCKE=1` 输出时钟；
  - `d300_uart_smr_out_en(smr)`：`SOE` 独立于模式。
- `hw/fr/nikon_d300.c`：`D300AUart` 增 `int smr_mode`（默认 0），在 `d300_a_uart_add()` 由 `D300_A_UART_SMR_MODE=1` 置位；`D300_A_UART_SMR_MODE_LOG=1` 在 UART1 写 `+0x03`(SMR) 时输出 `SMR-MODE smr/mode/valid/sync/msb/clk/oe` 诊断行；`D300_A_UART_SMR_MODE_SELFTEST=1` 在 `d300_a_init` 一次性重放 30 条手册样例。无新定时器、无伪造 IRQ、无波形电平改动。
- 同步 `qemu-fr/docs/device-env-vars.md(.en.md)` 三旋钮 `D300_A_UART_SMR_MODE` / `_LOG` / `_SELFTEST`。
- 默认关（`u->smr_mode == 0`）逐字节沿用原 SMR 写路径，零回归。

## 3. 验证结果

确定性探针 `qemu-fr/tools/probe_r81_uart_smr_mode.py` **19 PASS / 0 FAIL**（连续 3 次一致；artifact `results/analysis/artifacts/r81_uart_smr_mode/r81_uart_smr_mode.json`）：

- **静态 12**：C/H 锚点、nikon_d300.c 接线、meson/中英 env 文档同步、纯函数 30 条手册样例重放 0 失配、模式合法性、`BDS`/`SCKE` 模式门控与 `SOE` 独立性非恒真反事实。
- **动态 7**（真实 `d300-a` QEMU）：
  1. `D300_A_UART_SMR_MODE=1 + _SELFTEST=1`：30 条 `FR-UART-SMR-TEST` 经真实纯函数全部 PASS，tag/smr/expect 逐条一致；
  2. 客户机自然写 SMR + `_LOG=1`：全部 `SMR-MODE` 行按纯函数重放 0 失配；客户机真实 `SMR=0x4F` 解码为 `mode=2, valid=1, sync=1, msb=1, clk=1, oe=1`；
  3. 默认关 + `_LOG=1` + 同刺激：0 条 `SMR-MODE`（默认路径零改动反事实）。

**快速验证全绿**：`wsl_build.sh -Werror` 编译全绿；`--spi-selftest` 20/20、`--spi-duplex` 默认 PASS、`probe_acpu_uarts.py` 7/7、`probe_r71_uart_fbyte_trig.py` 13/13～`probe_r80_uart_fcr_ctrl.py` 21/21 全部 0 FAIL；`audit_assertions.py` 252 探针 0 FAIL / 75 既有 WARN（新探针 0 WARN）；`audit_boundaries.py` 新 3 旋钮全部已文档化（device_vars=216 / undocumented_device=35）；文档相对链接检查本轮 0 broken。按约定未跑全量 `gate_all.sh`（81 < 123）。

## 4. 仍开放

- 本轮仅落地 SMR 模式/时钟/位序的寄存器级解码与诊断；`BDS` MSB/LSB first 与 `SCKE` 时钟极性尚未落到逐位 TX/RX 波形引擎；mode 2 主从切换、mode 4 I²C 总线仲裁与真机硅级测定仍开放。
- 仅 UART1（`reg_size>=16`，SMR=+3）接入解码；UART0/UART3 的 +3 为 DR 非 SMR。

## 5. 复现

`QEMU=<qemu-system-fr> python3 qemu-fr/tools/probe_r81_uart_smr_mode.py`
