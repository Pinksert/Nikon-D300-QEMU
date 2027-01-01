# Round 314：UART1 FIFO/非 FIFO 统一 SSR.RDRF 契约（默认关）

## 1. 选点与背景

- 驱动主线：`KNOWN_ISSUES.md` §一.1（P1 `[OPEN]`，A↔B 真实 IPC 与 A 侧 Task1/Task6 启动链）。
- 承接 R313：R313 将 R260 历史动态轨迹根因锁定为 R262 读 RDR 的 RX FIFO 守卫，并留下默认关的取证兼容开关 `D300_A_UART_R260_RDR_COMPAT=1`，但该开关只是复现历史行为，不补齐真实 FIFO/非 FIFO `SSR.RDRF` 更新契约。
- 本轮子缺口：在默认关开关 `D300_A_UART_RDRF_FIFO_CONTRACT=1` 下，按一手硬件规格为 UART1（`reg_size>=16`）实现 FIFO 与非 FIFO 统一的 `SSR.RDRF`（bit2）契约，并验证它能否替代历史兼容开关恢复 R260 轨迹。

## 2. 一手规格依据

- `docs/d300-open-source-references.md` §1 第一梯队 Infineon FR80 MB91610 Series Hardware Manual（CM71-10148 / Spec. # 002-04478 Rev.*A）Ch.24：
  - Table 24-7 / §24.4.3：SSR bit2 `RDRF` 表示接收数据寄存器/FIFO 有效数据状态；接收字节后置位，读空后清零，其余 SSR 位（ORE/FRE/PE/REC/TDRE/TBI）不受该刷新影响。
  - Table 24-12 / §24.5：FIFO 使能与否不改变 `RDRF` 作为接收有效状态位的基本语义；R256 的非 FIFO `RIE` 中断门控只是旧模型边界，不应成为 `RDRF` 位模型本身的限制。
- 本轮不改变中断仲裁、R256 非 FIFO 路径和 R262 默认守卫；新开关默认 0 时二者逐字节不变。

## 3. 代码改动（默认关、零回归）

- `qemu-fr/hw/fr/d300_uart_scr.h/.c`：新增纯函数
  `d300_uart_rx_rdrf_contract(ssr, remaining_cnt, model_on)`。`model_on=0` 原样返回；启用时按 `remaining_cnt>0` 置/清 `SSR.RDRF(bit2)` 并保持其余 7 位。
- `qemu-fr/hw/fr/d300_a_uart.h/.c`：新增字段 `rdrf_fifo_contract`（仅 UART1 `reg_size>=16` 且开启 `D300_A_UART_RDRF_FIFO_CONTRACT=1` 时生效）与 4 处接线：
  1. `d300_a_uart_rie_rx_refresh_rdrf`：开关打开时优先走统一契约（不受 `FCR0.FE/FCR1:FSEL` 门控）；
  2. 读 RDR 路径：开关打开时更新 `RDRF` 并清 `rx_pending_irq`，与原 R262/R313 分支并列，保留原始 `if (u->rie_rx && ...)` 默认片段与 R313 兼容分支；
  3. `fcr_ctrl` 清零路径：RX 缓冲清零后同步刷新 `RDRF`；
  4. 旧 FCR 写路径清零分支：同样同步刷新 `RDRF`。
- 默认路径（开关 0）仍走 R262 守卫；`D300_A_UART_R260_RDR_COMPAT=1` 行为不变。
- `qemu-fr/docs/device-env-vars.md` 与 `.en.md` 同步新增 `D300_A_UART_RDRF_FIFO_CONTRACT=1` 行并链接本报告。

## 4. 确定性探针与实测结果

探针：`qemu-fr/tools/probe_r314_uart_fifo_rdrf_contract.py`；artifact：
`results/analysis/artifacts/r314_uart_fifo_rdrf_contract/r314_uart_fifo_rdrf_contract.json`。
本轮运行 **7 PASS / 0 FAIL**：

| 项 | 内容 | 结果 |
| --- | --- | --- |
| P1 | 40 组纯函数契约表（5 SSR × 4 计数 × FIFO 开关）；4 组设备门控仅 `env=1 && reg_size>=16` 生效；set/clear 反事实翻转 | PASS |
| P1b | FIFO on/off 两条队列轨迹 `push,push,pop,pop,FCR clear`：`RDRF` 均 `1→1→1→0→0`、计数 `1→2→1→0→0`、ORE bit3 保持；旧非 FIFO 门控看不到 FIFO 下 RDRF | PASS |
| S1 | 静态锚点：env 调用唯一、4 处 `rdrf_fifo_contract` 分支/纯函数调用、头文件字段与声明定义、R313 兼容 env 仍唯一、R262 默认片段完整、旧临时 env 残留 0、双语文档齐全 | PASS |
| D0 | 真实双机桥 R260 preload-pause all8、默认 env 关：`phase=c01`、`b_count=3`、`rx80=398`、三 PC `0x81C7C/0x81C90/0x81C9E` 全 0、STW 1 条 | PASS |
| D1 | 同脚本仅开 `D300_A_UART_RDRF_FIFO_CONTRACT=1`：本次 `phase=spi`、`b_count=232`、`rx80=4413`、三 PC 各 1、STW 2 条；独立复跑观测到 early（0/0/0，rx80≈611–632）与 deep（1/1/1，rx80≈4030–4415）两种稳定轨迹 | PASS |
| D2 | 同脚本仅开 `D300_A_UART_R260_RDR_COMPAT=1`：`phase=spi`、`b_count=233`、`rx80=4503`、三 PC 各 1、STW 2 条，证明 R313 兼容路径在本构建仍成立 | PASS |
| CF | 反事实非恒真：D0↔D1 仅新增合同 env 即 `phase c01→spi`、`b_count 3→232`、`rx80 398→4413`；纯模型 set/clear 与队列覆盖一致 | PASS |

## 5. 结论与边界

- 规格化统一 `RDRF` 契约打开后（无需 `R260_RDR_COMPAT`），R260 all8 合法帧可从 `phase=c01/b_count=3` 推进到 `phase=spi/b_count>100`，并在多数运行进入 Task 1 post-wait 三个深处 PC（各 1 次）与 `[0x3F0EC]` STW 两条；说明该历史深层路径的 RDRF 语义可由一手规格契约覆盖，而非只能依赖兼容开关。
- 同时观测到 QEMU 调度竞赛下的 early/deep 双模：`RDRF` 到达即置位改变了固件轮询/中断交错，early 轨迹三 PC 仍为 0。该不稳定性已作为边界登记；不能据此声称自然外设事件源或 A↔B 真实 IPC 已打通。
- R313 兼容开关继续保留用于逐字节复现历史 artifact；P1 §一.1 仍 `[OPEN]`。

## 6. 验证与文档

- `wsl_build.sh`（`-Werror`）编译通过。
- 快速验证：`--spi-selftest` 30/30 PASS；`--spi-duplex` 默认 PASS（`phase=spi b_count=56 cmd02_windows=2`）；`probe_acpu_uarts.py` 7/7 PASS；R313 探针复跑 7/7 PASS。
- 审计：`audit_assertions.py qemu-fr/tools` 481 文件 0 FAIL / 76 WARN；`audit_boundaries.py` 为 `source_sites=2687/env_total=696/device_vars=322/undocumented_device=32`；`audit_docs.py --max-active-kb 100` 实测 `files=620 relative_links=2354 broken=0 active=8 oversized=0 dup_headings=0`；`check_upload_rules.py` pending 模式 PASS。
- 本轮新增：探针 1（累计 481）、专题报告 1（累计 467）、artifact 子目录 1（累计 366）；同步 `KNOWN_ISSUES.md`、`docs/progress-log.md`、`results/analysis/README.md`、`README.md`、`README.en.md` 及相关索引计数；R302 进展、R310 KNOWN 活跃段与速查行分别原文归档至 `docs/archive/progress-log-r302.md`、`docs/archive/known-issues-p1-chain-detail-r310.md`、`results/analysis/round-index-r310.md`。
