# Round 242 · UART1 FRIIE 连续接收空闲事件时间线模型（默认关）

- 对应 KNOWN_ISSUES：§4 P2「FCR/FSR/BSM/ICR 剩余边界」——Round 82 仅覆盖瞬时谓词与 FCR/FBYTE 写点诊断，跨 RX/RDR/FCR/SCR 事件的粘滞 RDRF、8 时钟空闲推进与 `RIE && RDRF` 中断线尚未建模。
- 一手依据：`docs/d300-open-source-references.md` §1 第一梯队 Cypress/Infineon *MB91610 Series FR80 Hardware Manual*（CM71-10148 / 002-04478 Rev.*A）Ch.24 §24.4.7 FCR1:FRIIE(bit3,0x08)、§24.14.2、§24.21.11 Table 24-47。
- 实现：`qemu-fr/hw/fr/d300_uart_frii.h/.c` 新增 `D300UartFriiTimeline` 纯函数状态机；`qemu-fr/hw/fr/nikon_d300.c` 默认关环境变量 `D300_A_UART_FRIIE_TIMELINE=1` 接线，仅 A-CPU UART1(`reg_size>=16`) 启用，开启后只输出 `FR-A-UART: FRII-TIMELINE` 诊断行，不修改 `rx_buf`、寄存器或既有 IRQ 仲裁。
- 探针：`qemu-fr/tools/probe_r242_uart1_friie_event_timeline.py`（14 PASS / 0 FAIL）。
- Artifact：`results/analysis/artifacts/r242_uart1_friie_event_timeline/r242_uart1_friie_event_timeline.json`。

---

## 一、模型语义

| 维度 | Round 82 既有 | Round 242 新增 |
|---|---|---|
| 谓词 | `match`、`idle_rdrf`、`rx_irq` 纯函数 | 跨事件状态机 `D300UartFriiTimeline` |
| 空闲计数 | 调用点用 `now-last_ns` 即时求差 | `tick(delta_clocks)` 推进并保持 0..255，7/8 边界 |
| RDRF | 每点重算 | 置位后粘滞；空 FIFO 读清位并重启计数，非空读保持 |
| 中断线 | 纯函数 `rie && rdrf` | 状态内维护 `irq=rie && rdrf`，SCR:RIE 写更新 |
| FCR 写 | 仅诊断 | `config(fcr0,fcr1,target,cnt,clear)`；禁能/清 FIFO 归零 |

事件顺序：`init` 在 UART1 realize 输出；RX 字节到达输出 `ev=rx`（`idle=0`、`evcnt+1`）；RDR 读输出 `ev=rdr`（空 FIFO 清 RDRF/idle，非空保持粘滞）；FCR0/FCR1(+0x0c..0x0f) 写输出 `ev=fcr0/fcr1`（按 FSEL 选 FBYTE target、FCLx 清除）；SCR 写输出 `ev=scr`（更新 RIE）。

## 二、关键边界与反事实

- 空闲 7 时钟不置 RDRF；第 8 时钟置 RDRF 且 RIE 时 `irq=1`。
- 相等匹配 `rx_cnt==target`（target>0）置 RDRF；3/4 不触发、4/4 触发。
- 空 FIFO 读 RDR 清 RDRF 并重启空闲计数；非空读保持粘滞，读到空才清。
- FIFO 禁能（按 FSEL 选 FE2/FE1）清空闲/RDRF/IRQ；`FCLx` 清除后计数与 RDRF 归零。
- 反事实 `FRIIE=0` 下空闲 12 时钟不置 RDRF；默认关同刺激 0 条 `FRII-TIMELINE` 行、legacy RX 行仍在。

## 三、验证结果

| 类别 | 结果 |
|---|---|
| C 纯函数自检 `_SELFTEST=1` | **18/18 PASS**，`RESULT PASS (fails=0 cases=18)` |
| 独立 Python 规格重放 | 11 组事件/边界样例 0 失配 |
| 真实 d300-a UART1 注入 48 字节 | 1 init + 48 rx 共 49 行；`en/rdrf/irq/evcnt` 不变量 0 失配 |
| 默认关反事实 | 0 条 `FRII-TIMELINE`；48 条 legacy `rx` 行保留 |
| 探针总计 | **14/14 PASS** |
| 构建 | `bash qemu-fr/tools/wsl_build.sh`（`-Werror`）通过 |

说明：本轮真实 QEMU 注入仅覆盖 RX 事件路径（固件在 3–5 s 窗口未读 UART1 RDR）；RDR 空清/非空粘滞、FCR/FRIIE 边界由真实 C 纯函数 18 项自检与独立规格确定性覆盖，未伪造固件读操作或上游事件。

## 四、边界与下一轮线索

- 本模型只记录时间线，不接管 `SSR.RDRF` 写入、`RIE` 中断请求或 `fr_request_irq`；真实硬件中断行为仍需自然固件配置 FCR/SCR 后复核。
- 真实 QEMU 动态窗口未观察到固件配置 UART1 FCR/FBYTE/SCR 或读 RDR；后续可在自然启动更后阶段或标准底座日志中观察是否出现 `ev=fcr*`/`ev=scr`/`ev=rdr` 行。
- 默认关逐字节零改动；未运行全量 `gate_all.sh`。
