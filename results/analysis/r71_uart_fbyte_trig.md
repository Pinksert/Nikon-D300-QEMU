# Round 71 — FR80 UART 接收 FIFO 触发级相等匹配（FBYTE / FCR0 / FCR1）

> 基线：`1b92364`（上传硬性规定增补）；本轮改 `nikon_d300.c`（默认关）、新增探针与文档，快速验证全绿，按约定未跑全量 `gate_all.sh`。多智能体协作：A 选点与手册依据、B 实现与探针、C 报告与文档索引同步。
> 外部来源：[`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队「Cypress/Infineon FR80 MB91610 Series Hardware Manual（CM71-10148 / Spec. # 002-04478 Rev.*A）」Ch.24「Multi-function Serial Interface」§24.4.7 FCR1 / §24.4.8 FCR0 / §24.4.9 FBYTE1/FBYTE2 / §24.5 Table 24-12（及 Table 24-3 字节视图）；一手位定义与触发判据均取自该手册。

## 1. 依据与架构边界

选点为 A-CPU UART1（`0x00080..0x0008F`，`reg_size=16`，`D300_A_UART1_IRQ=1` 时挂 `rx_timer`）的接收 FIFO 触发级。既有模型只用 `+0x0c` 直接字节阈值与 `cnt>=thresh` 近似；本轮依据同 CPU 家族 FR80 手册补齐默认关模型层：

- **FCR1（+0x0e，16 位寄存器高半字节的字节视图）**：`FSEL=bit0(0x01)`、`FTIE=0x02`、`FDRQ=0x04`、`FRIIE=0x08`、`FLSTE=0x10`；初值 `00-00100_B`（`FSEL=0`）。`FSEL=0 → RX=FIFO2/FBYTE2(+0x0c)/FE2`，`FSEL=1 → RX=FIFO1/FBYTE1(+0x0d)/FE1`。
- **FCR0（+0x0f，低半字节字节视图）**：`FE1=0x01`、`FE2=0x02`、`FCL1=0x04`、`FCL2=0x08`、`FSET=0x10`、`FLD=0x20`、`FLST=0x40`；`FE1/FE2` 为对应 FIFO 使能门控。
- **§24.5 Table 24-12**：RDRF 在「接收数据数 == FBYTE_RX 设定数」时置 1，即**相等匹配 `cnt==target`**，而非 `>=`；`FBYTE2(+0x0c)/FBYTE1(+0x0d)` 写为触发接收中断的传送数、读为有效数据数。这是与既有 `cnt>=thresh` 近似的关键差异，也是反事实非恒真的判据来源。

**架构边界**：手册寄存器为 16 位，D300 固件按字节访问 `+0x0c..+0x0f`；「高半字节→`+0x0e`、低半字节→`+0x0f`」的字节视图映射依固件写入序列与 Table 24-3 推定，未做真机硅级测定（与 R68/R70 同属一手手册参照的模型层）。FRIIE 的 8 时钟接收空闲触发、FSET/FLD/FLST 重传语义、双 FIFO 独立缓冲均未建模（当前仍为单一 `rx_buf`），属有意保守简化。

## 2. C 侧实现（`qemu-fr/hw/fr/nikon_d300.c`）

在 UART1 既有 `cnt>=thresh` 路径上叠加默认关相等匹配层，开关 `D300_A_UART_FIFO_FBYTE=1`（默认 0）：

- `D300AUart` 新增 `int fifo_fbyte` 与 `uint32_t fbyte_fires`（相等匹配触发计数，`reset` 清零）。
- 纯函数 `d300_a_uart_fbyte_rx_fire(u, cnt)`：默认关（`fifo_fbyte==0`）或 `reg_size<16` 恒返回 `false`；启用时按 `FCR1.FSEL` 选 `target`（`0→regs[0x0c]`、`1→regs[0x0d]`）、按对应 FIFO 使能位（`FSEL=0→FE2(0x02)`、`FSEL=1→FE1(0x01)`）门控，判 `target != 0 && (fcr0 & fe_mask) != 0 && cnt == target`。`cnt > target` 返回 `false`，刻意与旧 `>=` 区分。
- `d300_a_uart_fbyte_target()` 与诊断函数 `d300_a_uart_fbyte_diag()`：仅在启用时由 `+0x0c..+0x0f` 写/读与 RX 触发输出 `FBYTE-TRIG <event> cnt=.. fbyte=.. fcr0=.. fcr1=.. fsel=.. match=eq|ne fires=..`。
- `rx_cb` UART1 分支：启用时改用相等匹配判据并递增 `fbyte_fires`；默认关逐字节沿用原 `cnt>=thresh` 路径。
- `write/read`：启用时按 FCR0/FCR1/FBYTE 语义处理 `+0x0c..+0x0f`（含 FE 门控与 FCL 清 FIFO 等），默认关仅保留 `+0x0c` 原行为。

**零回归保证**：`fifo_fbyte=0`（默认）时 `d300_a_uart_fbyte_rx_fire` 恒 `false`、不调用 `FBYTE-TRIG` 诊断，原路径逐字节零改动。同步 `qemu-fr/docs/device-env-vars.md(.en.md)`。

## 3. 固件实测对齐与验证结果

**固件实测对齐**：`r11_odd_rx.log` 与 `probe_acpu_uarts.py` 中 UART1 初始化序列 `wr 0x0008e=0x04`（`FSEL=0`）、`wr 0x0008c=0x0e→0x02`（`FBYTE2=2`）、`wr 0x0008f=0x0f`（`FE1|FE2`），与日志 `raise RX IRQ vec=0x23 lvl=1 (cnt=2 thresh=2)` 的 `thresh=2` 吻合，确认本轮位定义与触发级设定来自真实固件而非假想。

- `probe_r71_uart_fbyte_trig.py`：**13 PASS / 0 FAIL**（静态 6：12 处 C 锚点、默认关原路径锚点、`device-env-vars.md(.en.md)` 文档与默认关零改动说明、10 组纯函数边界、`cnt=5 target=2` 反事实非恒真；动态真实 `d300-a` QEMU 7）：
  - **A 组（默认关）**：`probe_acpu_uarts.py` 7/7 语义回归且 `raise RX IRQ (cnt=2 thresh=2)` 不变、0 条 `FBYTE-TRIG`。
  - **B 组（开模型）**：2 字节注入 → `FBYTE-TRIG fire cnt=2 fbyte=2 fcr0=0x0f fcr1=0x04 fsel=0 match=eq fires=1`，且 `vec 0x23` RX IRQ 触发（`FCR1=0x04` 即 `FSEL=0`、`FCR0=0x0f` 即 `FE1|FE2`，与固件对齐）。
  - **C 组（反事实）**：单次 `sendall(bytes([0xAA]*5))` 突发到达（`rx 0xaa (fifo=5)`）→ `FBYTE-TRIG ... cnt=5 fbyte=2 match=ne fires=0`、0 条 `vec 0x23` IRQ；默认关同刺激下 `cnt=5 >= thresh=2` 仍触发 IRQ 作反向对照，证明相等匹配真实生效而非恒真。
  - 机器可读产物：`results/analysis/artifacts/r71_uart_fbyte_trig/r71_uart_fbyte_trig.json`（含四组真实 QEMU 完整日志与 `FBYTE-TRIG` 解析）。
- 快速验证全绿：`wsl_build.sh -Werror` 全绿；`--spi-selftest` 20/20、`--spi-duplex` 默认 PASS、`probe_acpu_uarts.py` 7/7、`probe_r68_uart_bgr_timing.py` 10/10、`probe_r70_bgr_oversample.py` 8/8；`audit_assertions.py` 242 探针 0 FAIL / 75 既有 WARN（新探针 0 WARN）；`audit_boundaries.py` `device_vars=187`（+1 新旋钮已入文档）/ `undocumented_device=31` 不增；`check_local_paths.py` PASS 0 处。

## 4. 与 R68/R69/R70 的区别

R68 是 BGR 分频、R70 是异步过采样下限（均只动 BGR/波特率路径），R69 是第三方独立实现交叉校验；本轮首次引入 FR80 Ch.24 的 FCR1/FCR0/FBYTE 接收 FIFO 相等匹配判据，闭环 R70 §4 留空的「`+0x0c` 直接字节阈值 vs 手册触发级编码」缺口。

## 5. 仍开放边界

- 16 位手册寄存器到 D300 字节访问 `+0x0c..+0x0f` 的字节视图映射依固件写入序列与 Table 24-3 推定，未在 D300 真机做硅级测定。
- FRIIE 8 时钟接收空闲触发、FSET/FLD/FLST 重传语义与双 FIFO 独立缓冲未建模（当前单一 `rx_buf`），维持保守简化。
- 复现：`QEMU=<qemu-system-fr> python3 qemu-fr/tools/probe_r71_uart_fbyte_trig.py`。
