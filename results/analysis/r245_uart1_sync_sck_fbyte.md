# Round 245：UART1 CSIO/FBYTE 帧预算与 SCK 脉冲/边沿诊断模型（默认关）

> 对应 KNOWN_ISSUES：§4 P2「FCR/FSR/BSM/ICR 剩余边界」（串口/FCR/FRIIE 条目）。
> 外部依据：[`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队 Cypress/Infineon MB91610 Series FR80 Hardware Manual（CM71-10148 / Spec. # 002-04478 Rev.*A）Ch.24 §24.4.2 Table 24-6、§24.4.7–24.4.9 FCR1/FCR0/FBYTE1/FBYTE2、§24.5.2 Clock-Synchronous Mode（CSIO operation）。

## 1. 选点与边界

Round 102 只建模单帧位串移位与 `SMR:SCKE/SOE/BDS` 角色门控；手册 §24.5.2 CSIO operation 还规定：主控为 `SCR:MS=0` 且 `SMR:SCKE=1`，从属为 `SCR:MS=1` 且 `SMR:SCKE=0`；收发 FIFO 使能时由 `FBYTE1/FBYTE2` 设定传输帧数，主控据此输出相应数量 SCK 脉冲。本轮在默认关诊断层补齐「`FCR1:FSEL` 选 TX FIFO → 对应 `FCR0:FE1/FE2` 使能门 → 对应 `FBYTE1/FBYTE2` 帧预算 → 帧数 × 5/6/7/8/9 位数据宽 → SCK 脉冲数与双沿数」纯函数并结合显式 `SCR:MS`+`SMR:SCKE` 主从配对校验。

- **新开关**：`D300_A_UART_SYNC_SCK=1`（仅 A-CPU UART1，`reg_size>=16`）、`D300_A_UART_SYNC_SCK_SELFTEST=1`；默认关，不建定时器、不接 IRQ、不改寄存器/FIFO/字节流。
- **不改动**：默认关路径逐字节零改动；未接管 `d300_uart_sync`（R102）既有 `SYNC-STATE` 日志与数据路径；未猜测 `SCR:MS` 在 D300 固件实测字节视图中的位偏移，`SCR:MS` 仅作为显式纯函数入参做配对校验。

## 2. 模型与规格口径

`qemu-fr/hw/fr/d300_uart_sync_sck.{h,c}` 新增：

- `d300_uart_sync_role_pair(scr_ms, smr)`：mode2 下 `(MS=0,SCKE=1)->1` 主控、`(MS=1,SCKE=0)->0` 从属、冲突 `-1`、非 mode2 `-2`。
- `d300_uart_sync_sck_plan(smr, escr, fcr0, fcr1, fbyte1, fbyte2, plan)`：`FSEL=0` 选 TX FIFO1/FE1/FBYTE1，`FSEL=1` 选 TX FIFO2/FE2/FBYTE2；对应 FE 禁能时按 1 帧，使能时 `frames=FBYTE`（0→0 帧，255 上限）；`pulses=frames*data_bits`（仅主控，从属为 0），`edges=pulses*2`；非法数据宽/非 mode2 为 0。
- 设备级自检重放 16 条样例并输出 `FR-UART-SYNC-SCK-TEST ... PASS|FAIL` + `counterfactual` + `RESULT PASS (fails=0 cases=16)`。
- `nikon_d300.c` 仅在 `u->sync_sck && reg_size>=16` 的 UART1 TDR 写路径输出 `FR-A-UART[0x00080]: SYNC-SCK ...` 诊断行；中英文 `device-env-vars.md(.en)` 同步两键。

## 3. 验证结果

- **构建**：`bash qemu-fr/tools/wsl_build.sh`（ninja `-Werror`）通过。
- **探针**：`python3 qemu-fr/tools/probe_r245_uart1_sync_sck_fbyte.py` **14 PASS / 0 FAIL**，工件 `results/analysis/artifacts/r245_uart1_sync_sck_fbyte/r245_uart1_sync_sck_fbyte.json`。
- **静态（7 PASS）**：H/C/nikon 锚点齐全；meson 加入 `d300_uart_sync_sck.c`；中英 env 文档同步 2 键；默认关锚点存在；独立 Python 规格重放 16 条向量 0 失配；非恒真边界（FIFO=0 1 帧 8 脉冲 vs FBYTE=3 24 脉冲、从属 0、FBYTE=0 0、9-bit 27）；`SCR:MS+SMR:SCKE` 6 组配对校验。
- **真实 QEMU（7 PASS）**：selftest 16 条日志逐条 PASS 且与独立 Python 规格逐字段 0 失配；`RESULT PASS(fails=0 cases=16)` 与 `counterfactual PASS`；开启自然 UART1 TDR 写产生 38 条 `SYNC-SCK` 行（data 多值 `[0,5]`），逐字段重放 0 失配；默认关同刺激 0 条 `SYNC-SCK` 行而 42 条 legacy `tx 0x..` 行仍在（反事实）。
- **自然窗口实证**：真实 4.5 s `d300-a` 启动窗口内 UART1 写 TDR 时寄存器为 `smr=0x4f`、`escr=0x00`、`fcr0=0x0f`、`fcr1=0x04`、`FBYTE1=0`，故模型输出 `fifo=1 fe=1 fbyte=0 frames=0 pulses=0`；这暴露了「FIFO 使能但 FBYTE=0」在自然固件中的真实配置，模型按手册字面帧数取 0 帧，未做硅级测定，不以此断言实际硬件不发 SCK。
- **回归**：`--spi-selftest` 30/30 PASS；`--spi-duplex` 默认 PASS；`probe_acpu_uarts.py` 7/7 PASS；`probe_r102_uart_sync_mode2.py` 20 PASS/0 FAIL；`probe_r242_uart1_friie_event_timeline.py` 14/14 PASS；`audit_assertions.py qemu-fr/tools` PASS（408 探针 0 FAIL/76 WARN）；`audit_boundaries.py` 退出 0；`audit_docs.py` broken=0。未跑全量 `gate_all.sh`。

## 4. 仍开放边界

- `SCR:MS` 的 D300 固件字节视图位偏移未定位，运行期角色仍按 R102 的 `SMR:SCKE` 推导；仅纯函数层支持显式 `SCR:MS` 配对校验。
- `FBYTE=0` 在 FIFO 使能时的真实硬件含义（0 帧 / 等价默认值 / 未设定）未做真机硅级或手册逐页核实；本轮按字面 0 帧建模并保留反事实，不用于改写发送路径。
- 仅统计逻辑 SCK 脉冲/边沿数量，未输出引脚电平时序、SCK 空闲电平或建立/保持时间；Φ 真机测定仍属 P2 边界。
