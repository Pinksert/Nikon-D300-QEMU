# Round 79 — FR80 MB91610 UART ESCR/SMR 帧格式解码模型

> 日期：2026-12-28　|　基线：Round 78（`270a88f`）→ Round 79
> 单智能体串行、默认关、零回归；不改任何受跟踪运行产物 JSON。

## 1. 缺口与一手规格

[`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队已纳入 Cypress/Infineon **MB91610 Series FR80 Hardware Manual**（CM71-10148 / Spec. # 002-04478 Rev.*A），Round 68/70 落地 BGR 分频与过采样下限，但 `d300_a_uart_frame_ns()` 仍硬编码 **10 位异步帧**（1 起始 + 8 数据 + 1 停止）；而同章 ESCR/SMR 定义了 5–9 位数据、可选偶/奇校验与 1–4 位停止位，帧长可为 7–15 位。本轮核对一手规格：

- **Ch.24 §24.4.2 Table 24-6（SMR，+3）**：`MD2MD1MD0`（bit7..5：000=mode0 异步普通、001=mode1 异步多机、010=mode2 时钟同步、100=mode4 I²C）、`SBL`（bit4 停止位长度选择）、`BDS`（bit2 传输方向 0=LSB/1=MSB first）、`SCKE`/`SOE`。
- **Ch.24 §24.4.4 Table 24-8（ESCR，+1）**：`ESBL`(bit6)、`INV`(bit5 反相 NRZ)、`PEN`(bit4 校验使能，仅 mode 0 有效)、`P`(bit3 0=偶/1=奇)、`L2L1L0`(bit2..0：000=8、001=5、010=6、011=7、100=9 位；101/110/111 禁用)；停止位数 = `1 + SMR:SBL + 2*ESCR:ESBL`（1..4 位）。
- **§24.6 Fig.24-20 / Fig.24-21 与 AN99218 §2.2**：一帧 = 1 起始 + 数据位 + 校验位(可选) + 停止位（7..15 位）；奇偶校验位由数据位 1 的个数按偶/奇补齐；NRZ/反相 NRZ 传输。

客户机自然写 UART1 `SMR=0x4F`（mode 2）、`ESCR=0x00`（8 位数据、无校验、1 停止位）→ 帧长 10 位，与原硬编码一致，是严格的一手语义加厚而非改变既有行为。

## 2. 落地内容（默认关）

- 新增 `qemu-fr/hw/fr/d300_uart_fmt.c/.h` 与 `hw/fr/meson.build` 条目，6 个纯函数：
  - `d300_uart_fmt_data_bits(escr)`：`L2L1L0` → 8/5/6/7/9，禁用编码返回 0；
  - `d300_uart_fmt_stop_bits(smr, escr)`：`1 + SBL + 2*ESBL`；
  - `d300_uart_fmt_parity_en(smr, escr)`：`PEN && MD==000`（mode 0 only）；
  - `d300_uart_fmt_parity_odd(escr)`：`P` 位；
  - `d300_uart_fmt_frame_bits(smr, escr)`：`1 + data + parity + stop`，非法数据长度返回 0；
  - `d300_uart_fmt_parity_bit(data, data_bits, odd)`：低 `data_bits` 位偶/奇校验位。
- `hw/fr/nikon_d300.c`：`D300AUart` 增 `int ssr_fmt`（默认 0），在 `d300_a_uart_add()` 由 `D300_A_UART_FRAME_FMT=1` 置位；`d300_a_uart_frame_ns()` 仅当 `u->ssr_fmt && u->reg_size >= 16`（UART1，ESCR=+1/SMR=+3）时以 `d300_uart_fmt_frame_bits()` 推导帧位数替代原 10 位，非法编码回退 10 位；`D300_A_UART_FRAME_FMT_LOG=1` 在写 ESCR/SMR 时输出 `FRAME-FMT` 诊断行；`D300_A_UART_FRAME_FMT_SELFTEST=1` 在 `d300_a_init` 一次性重放 20 条手册样例。
- 同步 `qemu-fr/docs/device-env-vars.md(.en.md)` 三旋钮 `D300_A_UART_FRAME_FMT` / `_LOG` / `_SELFTEST`。
- 默认关（`u->ssr_fmt == 0`）逐字节沿用原 10 位帧，零回归。

## 3. 验证结果

确定性探针 `qemu-fr/tools/probe_r79_uart_frame_fmt.py` **21 PASS / 0 FAIL**（连续 3 次一致；artifact `results/analysis/artifacts/r79_uart_frame_fmt/r79_uart_frame_fmt.json`）：

- **静态 10**：C/H 锚点、nikon_d300.c 接线、meson/中英 env 文档同步、纯函数 20 条手册样例重放 0 失配、数据位宽/停止位/校验/帧位数四组非恒真反事实。
- **动态 11**（真实 `d300-a` QEMU）：
  1. `D300_A_UART_FRAME_FMT=1 + _SELFTEST=1`：20 条 `FR-UART-FMT-TEST` 经真实纯函数全部 PASS；
  2. 客户机自然写 SMR/ESCR + `_LOG=1` + `D300_A_UART_BGR_TIMING=1`：全部 `FRAME-FMT` 行按纯函数逐行重放 0 失配；客户机 `SMR=0x4F`/`ESCR=0x00` 解码为 8 数据位/1 停止位/无校验/10 位帧；对应 UART1 `BGR-TIMING v=15 clk=16000000 bps=1000000 frame_ns=10000`（`10×1e9/1e6`）验证帧位数已接入帧时长；
  3. 默认关 + `_LOG=1` + 同刺激：0 条 `FRAME-FMT`（默认 10 位帧逐字节零改动反事实）。

**快速验证全绿**：`wsl_build.sh -Werror` 编译全绿；`--spi-selftest` 20/20、`--spi-duplex` 默认 PASS、`probe_acpu_uarts.py` 7/7、`probe_r71_uart_fbyte_trig.py` 13/13、`probe_r72_bsm.py` 16/16、`probe_r73_icr.py` 22/22、`probe_r74_dim.py` 23/23、`probe_r75_icu_levels.py` 21/21、`probe_r76_tbr_vectors.py` 25/25、`probe_r77_uart_ssr_ore.py` 22/22、`probe_r78_uart_tx_tdre_tbi.py` 20/20；`audit_assertions.py` 250 探针 0 FAIL / 75 既有 WARN（新探针 0 WARN）；`audit_boundaries.py` 新 3 旋钮全部已文档化（device_vars=210 / undocumented_device=35）；文档相对链接检查 919 条仅 1 条既有归档断链、本轮 0 broken。按约定未跑全量 `gate_all.sh`（79 < 123）。

## 4. 仍开放

- 帧格式解码仅驱动 BGR 帧时长（而非逐位波形电平）；`INV` 反相 NRZ 与 `BDS` MSB/LSB first 未落到逐位 TX/RX 波形引擎；Φ 真机未测定、未做硅级测定。
- 仅 UART1（`reg_size>=16`，ESCR=+1/SMR=+3）接入帧格式推导；UART0/UART3 沿用原 10 位帧（其 +3 为 DR 非 SMR）。
